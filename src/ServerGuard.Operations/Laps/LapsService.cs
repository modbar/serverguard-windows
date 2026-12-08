using System.Runtime.Versioning;
using ServerGuard.Core.Directory;
using ServerGuard.Core.Execution;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Operations.Laps;

public sealed record LapsSettings(int PasswordAgeDays = 30, int PasswordLength = 15, int Complexity = 4);

public sealed record LapsEnableRequest(IReadOnlyList<string> TargetDns, LapsSettings? Settings);

public sealed record LapsComputer(string Name, string? Os, DateTimeOffset? Expires, bool Managed, string DistinguishedName);

public sealed record LapsStatus(
    bool ModuleAvailable, bool SchemaReady, bool Enabled, Guid? GpoId, IReadOnlyList<string> LinkedTo, LapsSettings Settings,
    int Computers, int Managed, IReadOnlyList<LapsComputer> List, string? Error);

public sealed record LapsPassword(string Computer, string? Account, string Password, DateTimeOffset? Updated, DateTimeOffset? Expires);

/// <summary>
/// Windows LAPS (built into Windows 10/11 and Server 2019+ since the April 2023 updates): every computer gets its own
/// local Administrator password, changed automatically and stored in its AD computer object. ServerGuard extends the
/// schema, grants computers the right to write their password, creates and links the policy, shows a password on demand
/// (audited) and forces a new one.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class LapsService(IPowerShellExecutor ps, AgentRegistry agents)
{
    public const string GpoName = "ServerGuard LAPS";
    /// <summary>Windows LAPS Group Policy registry root.</summary>
    public const string PolicyKey = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS";
    private const string Ad = "ActiveDirectory";

    private sealed class State
    {
        public Guid? GpoId { get; set; }
        public List<string> LinkedTo { get; set; } = [];
        public LapsSettings Settings { get; set; } = new();
    }

    private readonly string _file = JsonFile.PathOf("operations", "laps.json");
    private State Load() => JsonFile.Load<State>(_file) ?? new State();

    /// <summary>The policy values (pure, unit-tested). Passwords backed up to Active Directory; the built-in Administrator is managed.</summary>
    public static IReadOnlyList<(string Name, int Value)> PolicyValues(LapsSettings s)
    {
        if (s.PasswordAgeDays is < 1 or > 365) throw new ArgumentException("Password age must be 1 to 365 days.");
        if (s.PasswordLength is < 8 or > 64) throw new ArgumentException("Password length must be 8 to 64.");
        if (s.Complexity is < 1 or > 4) throw new ArgumentException("Complexity must be 1 to 4.");
        return [("BackupDirectory", 2), ("PasswordAgeDays", s.PasswordAgeDays), ("PasswordLength", s.PasswordLength), ("PasswordComplexity", s.Complexity)];
    }

    /// <summary>Converts msLAPS-PasswordExpirationTime (FILETIME, UTC) to a date.</summary>
    public static DateTimeOffset? FromFileTime(object? v) =>
        v is not null && long.TryParse(Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture), out var ft) && ft > 0
            ? DateTimeOffset.FromFileTime(ft).ToUniversalTime() : null;

    private async Task<bool> SchemaReadyAsync(CancellationToken ct)
    {
        var root = await ps.InvokeAsync(PsCommand.Of("Get-ADRootDSE").FromModule(Ad), ct);
        root.EnsureSuccess();
        var schema = root.Objects.FirstOrDefault()?.Str("schemaNamingContext") ?? throw new InvalidOperationException("Cannot read the AD schema location.");
        var r = await ps.InvokeAsync(PsCommand.Of("Get-ADObject").FromModule(Ad).With("SearchBase", schema).With("LDAPFilter", "(lDAPDisplayName=msLAPS-PasswordExpirationTime)"), ct);
        return r.Success && r.Objects.Count > 0;
    }

    private async Task<bool> ModuleAvailableAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(PsCommand.Of("Get-Module").With("ListAvailable", true).With("Name", "LAPS"), ct);
        return r.Success && r.Objects.Count > 0;
    }

    public async Task<LapsStatus> StatusAsync(CancellationToken ct)
    {
        var st = Load();
        bool module = false, schema = false;
        try
        {
            module = await ModuleAvailableAsync(ct);
            schema = await SchemaReadyAsync(ct);
            var props = schema ? new[] { "OperatingSystem", "PrimaryGroupID", "msLAPS-PasswordExpirationTime" } : ["OperatingSystem", "PrimaryGroupID"];
            var r = await ps.InvokeAsync(PsCommand.Of("Get-ADComputer").FromModule(Ad).With("Filter", "Enabled -eq 'True'").With("Properties", props), ct);
            r.EnsureSuccess();
            // Domain controllers (primary group 516 / RODC 521) have no local accounts: LAPS does not apply.
            var list = r.Objects.Where(o => o.Int("PrimaryGroupID") is not (516 or 521))
                .Select(o =>
                {
                    var exp = FromFileTime(o.GetValueOrDefault("msLAPS-PasswordExpirationTime"));
                    return new LapsComputer(o.Req("Name"), o.Str("OperatingSystem"), exp, exp is not null, o.Req("DistinguishedName"));
                })
                .OrderBy(c => c.Managed).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
            return new LapsStatus(module, schema, st.GpoId is not null, st.GpoId, st.LinkedTo, st.Settings, list.Count, list.Count(c => c.Managed), list, null);
        }
        catch (Exception ex) when (ex is PowerShellExecutionException or InvalidOperationException)
        {
            var msg = ex.Message.Contains("'ActiveDirectory'", StringComparison.OrdinalIgnoreCase)
                ? "Active Directory tools are not available here: run ServerGuard on a domain controller (or install RSAT AD tools)."
                : ex.Message;
            return new LapsStatus(module, schema, st.GpoId is not null, st.GpoId, st.LinkedTo, st.Settings, 0, 0, [], msg);
        }
    }

    public async Task<LapsStatus> EnableAsync(LapsEnableRequest req, CancellationToken ct)
    {
        var settings = req.Settings ?? new LapsSettings();
        var values = PolicyValues(settings);
        var targets = (req.TargetDns ?? []).Select(t => t.Trim()).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (targets.Count == 0) throw new ArgumentException("Choose at least one OU with computers (or the whole domain).");
        if (!await ModuleAvailableAsync(ct))
            throw new InvalidOperationException("The Windows LAPS PowerShell module is missing on this server: install the latest Windows updates (April 2023 or newer).");
        var domainDn = (await ps.InvokeAsync(PsCommand.Of("Get-ADDomain").FromModule(Ad), ct)).Objects.FirstOrDefault()?.Str("DistinguishedName")
                       ?? throw new InvalidOperationException("Cannot read the domain.");
        targets = targets.Select(t => t.Equals("domain", StringComparison.OrdinalIgnoreCase) ? domainDn : DirectoryValidation.DistinguishedName(t)).ToList();
        if (targets.Any(t => t.StartsWith("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Domain controllers do not use LAPS: choose the OUs with the users' computers.");

        // 1) Schema: the msLAPS-* attributes (needs Schema Admins; done once per forest).
        if (!await SchemaReadyAsync(ct))
        {
            var schema = await ps.InvokeAsync(PsCommand.Of("Update-LapsADSchema").FromModule("LAPS").With("Confirm", false).WithTimeout(TimeSpan.FromMinutes(5)), ct);
            if (!schema.Success)
                throw new InvalidOperationException("Extending the AD schema needs a Schema Admin. Open PowerShell as a member of Schema Admins on this server and run: Update-LapsADSchema  — then press Enable again. (" + string.Join(" ", schema.Errors) + ")");
        }
        // 2) Computers may write their own password.
        foreach (var t in targets)
            (await ps.InvokeAsync(PsCommand.Of("Set-LapsADComputerSelfPermission").FromModule("LAPS").With("Identity", t), ct)).EnsureSuccess();

        // 3) The policy (created once, values updated every time).
        var gpo = await ps.InvokeAsync(PsCommand.Of("Get-GPO").FromModule("GroupPolicy").With("Name", GpoName), ct);
        var id = gpo.Success && gpo.Objects.FirstOrDefault() is { } g && Guid.TryParse(g.Str("Id"), out var gid) ? gid : (Guid?)null;
        if (id is null)
        {
            var created = await ps.InvokeAsync(PsCommand.Of("New-GPO").FromModule("GroupPolicy").With("Name", GpoName)
                .With("Comment", "ServerGuard: Windows LAPS - unique local Administrator password per computer, stored in AD."), ct);
            created.EnsureSuccess();
            id = Guid.Parse(created.Objects[0].Req("Id"));
        }
        foreach (var (name, value) in values)
            (await ps.InvokeAsync(PsCommand.Of("Set-GPRegistryValue").FromModule("GroupPolicy").With("Guid", id.Value).With("Key", PolicyKey)
                .With("ValueName", name).With("Type", "DWord").With("Value", value), ct)).EnsureSuccess();

        // 4) Links (an existing link is fine).
        var st = Load();
        foreach (var t in targets)
        {
            var link = await ps.InvokeAsync(PsCommand.Of("New-GPLink").FromModule("GroupPolicy").With("Guid", id.Value).With("Target", t).With("LinkEnabled", "Yes"), ct);
            if (!link.Success && !string.Join(" ", link.Errors).Contains("already linked", StringComparison.OrdinalIgnoreCase)) link.EnsureSuccess();
            if (!st.LinkedTo.Contains(t, StringComparer.OrdinalIgnoreCase)) st.LinkedTo.Add(t);
        }
        st.GpoId = id;
        st.Settings = settings;
        JsonFile.Save(_file, st);
        return await StatusAsync(ct);
    }

    public async Task<LapsPassword> PasswordAsync(string computer, CancellationToken ct)
    {
        var name = DirectoryValidation.ComputerName(computer);
        var r = await ps.InvokeAsync(PsCommand.Of("Get-LapsADPassword").FromModule("LAPS").With("Identity", name).Switch("AsPlainText"), ct);
        r.EnsureSuccess();
        var o = r.Objects.FirstOrDefault() ?? throw new KeyNotFoundException($"No LAPS password stored for {name} yet (it appears after the computer applies the policy).");
        var password = o.Str("Password") ?? throw new KeyNotFoundException($"No LAPS password stored for {name} yet, or it cannot be decrypted ({o.Str("DecryptionStatus")}).");
        return new LapsPassword(name, o.Str("Account"), password, o.Date("PasswordUpdateTime"), o.Date("ExpirationTimestamp"));
    }

    /// <summary>Expires the current password now; the computer sets a new one at its next policy refresh (pushed now if its agent is online).</summary>
    public async Task<bool> RotateAsync(string computer, string actor, CancellationToken ct)
    {
        var name = DirectoryValidation.ComputerName(computer);
        (await ps.InvokeAsync(PsCommand.Of("Set-LapsADPasswordExpirationTime").FromModule("LAPS").With("Identity", name), ct)).EnsureSuccess();
        var agent = agents.List().FirstOrDefault(a => a.MachineName.Equals(name, StringComparison.OrdinalIgnoreCase) && a.Online);
        if (agent is null) return false;
        agents.Queue(agent.Id, Core.Agents.AgentCommandTypes.GpUpdate, null, actor);
        return true;
    }
}
