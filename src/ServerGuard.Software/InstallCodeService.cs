using System.Security.Cryptography;
using System.Text;
using ServerGuard.Core.Agents;
using ServerGuard.Core.Auditing;
using ServerGuard.Core.Software;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;

namespace ServerGuard.Software;

/// <summary>
/// Technician install codes (one device, 15 minutes, several installs) and the antivirus-override PIN (SuperAdmin only,
/// one device + one file, 5 minutes, single use). Kept in memory only, hashed: a server restart cancels every code.
/// </summary>
public sealed class InstallCodeService(
    AgentRegistry agents, IAuditLog audit, AlertService alerts, TimeProvider clock,
    Func<CancellationToken, Task<IReadOnlyList<string>?>> dcHostNames) : IInstallCodeChat
{
    private sealed record CodeEntry(string Hash, string IssuedTo, IReadOnlyList<string> Roles, DateTimeOffset ExpiresUtc);
    private sealed class PinEntry(string hash, DateTimeOffset expires)
    {
        public string Hash { get; } = hash;
        public DateTimeOffset ExpiresUtc { get; } = expires;
        public bool Used { get; set; }
        public int Wrong { get; set; }
    }

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, CodeEntry> _codes = [];
    private readonly Dictionary<Guid, int> _wrong = [];
    private readonly Dictionary<Guid, DateTimeOffset> _blockedUntil = [];
    private readonly Dictionary<string, List<DateTimeOffset>> _issuedBy = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(Guid, string), PinEntry> _pins = [];
    private readonly HashSet<(Guid, string)> _overridden = [];
    private readonly Dictionary<(Guid, string), int> _pinsAsked = [];

    private static string Sha(string s) => s.Trim().ToUpperInvariant();

    private async Task<InstallDeviceKind> KindAsync(AgentRecord a, CancellationToken ct)
    {
        IReadOnlyList<string>? dcs;
        try { dcs = await dcHostNames(ct); }
        catch (Exception) { dcs = null; }
        return InstallRules.Classify(a.Last?.Os, a.MachineName, dcs);
    }

    // ---------------- issuing ----------------

    public async Task<InstallCodeIssued> IssueAsync(string user, IReadOnlyList<string> roles, Guid agentId, string via, CancellationToken ct)
    {
        var agent = agents.Get(agentId) ?? throw new KeyNotFoundException("Device not found.");
        var kind = await KindAsync(agent, ct);
        if (!InstallRules.MayIssue(roles, kind))
        {
            await audit.AppendAsync(new AuditEvent(user, "install.code.issued", agent.MachineName, $"refused: {kind}", false, via), ct);
            throw new UnauthorizedAccessException(kind switch
            {
                InstallDeviceKind.DomainController =>
                    "مفيش أكواد تثبيت على الـ Domain Controllers: ادخل عليه بنفسك. / No install codes for domain controllers: sign in to it yourself.",
                InstallDeviceKind.Server => "أكواد السيرفرات للـ SuperAdmin بس. / Only a SuperAdmin can get a code for a server.",
                _ => "صلاحياتك في ServerGuard ما تسمحش بكود تثبيت. / Your ServerGuard roles do not allow install codes.",
            });
        }

        var now = clock.GetUtcNow();
        var code = InstallRules.NewCode();
        var expires = now + InstallRules.CodeLifetime;
        lock (_gate)
        {
            var times = _issuedBy.TryGetValue(user, out var t) ? t : _issuedBy[user] = [];
            times.RemoveAll(x => now - x > TimeSpan.FromHours(1));
            if (times.Count >= InstallRules.MaxCodesPerHour)
                throw new InvalidOperationException("طلبت أكواد كتير: استنى شوية. / Too many install codes this hour: try again later.");
            times.Add(now);
            _codes[agentId] = new CodeEntry(InstallRules.Hash(agentId, code), user, [.. roles], expires);
        }
        await audit.AppendAsync(new AuditEvent(user, "install.code.issued", agent.MachineName, $"expires {expires:u}", true, via), ct);
        return new InstallCodeIssued(agent.MachineName, code, expires);
    }

    /// <summary>The device a technician typed: an exact short-name match, else up to 5 names containing the text.</summary>
    public IReadOnlyList<AgentSummary> FindDevice(string text)
    {
        var t = text.Trim();
        if (t.Length == 0) return [];
        var all = agents.List();
        var exact = all.Where(a => a.MachineName.Split('.')[0].Equals(t, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exact.Count > 0) return exact;
        return [.. all.Where(a => a.MachineName.Contains(t, StringComparison.OrdinalIgnoreCase)).OrderBy(a => a.MachineName, StringComparer.OrdinalIgnoreCase).Take(5)];
    }

    public async Task<string> ChatReplyAsync(string user, IReadOnlyList<string> roles, string deviceText, CancellationToken ct)
    {
        if (deviceText.Trim().Length == 0) return "اكتب: /install اسم-الجهاز / Type: /install device-name";
        var found = FindDevice(deviceText);
        if (found.Count != 1 || !found[0].MachineName.Split('.')[0].Equals(deviceText.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            var reply = "مفيش جهاز بالاسم ده. / No device by that name.";
            return found.Count == 0 ? reply : reply + "\n" + string.Join("\n", found.Select(a => a.MachineName));
        }
        try
        {
            var c = await IssueAsync(user, roles, found[0].Id, "telegram", ct);
            var code = InstallRules.Display(c.Code);
            return $"🔐 كود التثبيت لـ {c.Machine}: {code} — صالح 15 دقيقة، للجهاز ده بس.\n🔐 Install code for {c.Machine}: {code} — valid 15 min, this device only.";
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException) { return e.Message; }
    }

    // ---------------- checking ----------------

    /// <summary>The code entry if this code is this agent's current one; counts wrong attempts and blocks after 5.</summary>
    private async Task<(CodeEntry? Entry, string? Reason)> CheckAsync(AgentRecord agent, string code, string action, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        CodeEntry? entry;
        lock (_gate)
        {
            if (_blockedUntil.TryGetValue(agent.Id, out var until))
            {
                if (until > now) return (null, InstallReasons.Blocked);
                _blockedUntil.Remove(agent.Id);
            }
            entry = _codes.GetValueOrDefault(agent.Id);
            var hash = InstallRules.Hash(agent.Id, code);
            var match = entry is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(entry.Hash), Encoding.ASCII.GetBytes(hash));
            if (!match)
            {
                var n = _wrong[agent.Id] = _wrong.GetValueOrDefault(agent.Id) + 1;
                if (n >= InstallRules.MaxWrong)
                {
                    _codes.Remove(agent.Id);
                    _wrong.Remove(agent.Id);
                    _blockedUntil[agent.Id] = now + InstallRules.BlockTime;
                }
                entry = null;
            }
        }
        if (entry is null)
        {
            await audit.AppendAsync(new AuditEvent($"agent:{agent.MachineName}", "install.code.wrong", agent.MachineName, action, false), ct);
            return (null, InstallReasons.Wrong);
        }
        if (entry.ExpiresUtc <= now)
        {
            lock (_gate) _codes.Remove(agent.Id);
            return (null, InstallReasons.Expired);
        }
        if (!InstallRules.MayIssue(entry.Roles, await KindAsync(agent, ct))) return (null, InstallReasons.NotAllowed);
        return (entry, null);
    }

    public async Task<InstallRedeemResponse> RedeemAsync(AgentRecord agent, InstallRedeemRequest req, CancellationToken ct)
    {
        var (entry, reason) = await CheckAsync(agent, req.Code, "redeem", ct);
        if (entry is null) return new(false, reason, null);
        var sha = Sha(req.Sha256);
        var detail = $"{req.FileName} sha256 {sha} signer {req.Signer ?? "none"} scan {req.Scan}" + (req.Threat is { } th ? $" threat {th}" : "");

        if (req.Scan == ScanOutcomes.Detected)
        {
            if (!InstallRules.MayOverride(entry.Roles)) return new(false, InstallReasons.OverrideNotAllowed, null);
            if (req.OverridePin is not { Length: > 0 } pin) return new(false, InstallReasons.OverrideNeeded, null);
            bool ok;
            lock (_gate)
            {
                ok = _pins.TryGetValue((agent.Id, sha), out var p) && !p.Used && p.ExpiresUtc > clock.GetUtcNow()
                    && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(p.Hash), Encoding.ASCII.GetBytes(InstallRules.Hash(agent.Id, pin)));
                if (ok)
                {
                    p!.Used = true;
                    _overridden.Add((agent.Id, sha));
                }
                else if (p is not null && ++p.Wrong >= InstallRules.MaxWrongPin) p.Used = true; // void: a new PIN must be asked for
            }
            if (!ok)
            {
                await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.override.used", agent.MachineName, "wrong or used PIN: " + detail, false), ct);
                return new(false, InstallReasons.BadPin, null);
            }
            await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.override.used", agent.MachineName, detail, true), ct);
        }

        lock (_gate) _wrong.Remove(agent.Id);
        await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.code.used", agent.MachineName, detail, true), ct);
        return new(true, null, entry.IssuedTo);
    }

    public async Task RevokeAsync(AgentRecord agent, string code, CancellationToken ct)
    {
        string? by = null;
        lock (_gate)
        {
            if (_codes.TryGetValue(agent.Id, out var e) && CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(e.Hash), Encoding.ASCII.GetBytes(InstallRules.Hash(agent.Id, code))))
            {
                _codes.Remove(agent.Id);
                by = e.IssuedTo;
            }
        }
        if (by is not null) await audit.AppendAsync(new AuditEvent(by, "install.code.revoked", agent.MachineName, "Done pressed", true), ct);
    }

    public async Task<(InstallOverrideResponse Response, string? Pin, string? Owner)> RequestOverrideAsync(AgentRecord agent, InstallOverrideRequest req, CancellationToken ct)
    {
        var (entry, reason) = await CheckAsync(agent, req.Code, "override", ct);
        if (entry is null) return (new(false, reason), null, null);
        if (!InstallRules.MayOverride(entry.Roles))
        {
            await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.override.requested", agent.MachineName, $"refused (not SuperAdmin): {req.FileName}", false), ct);
            return (new(false, InstallReasons.OverrideNotAllowed), null, null);
        }
        bool tooMany;
        lock (_gate)
        {
            var key = (agent.Id, entry.Hash);
            _pinsAsked[key] = _pinsAsked.GetValueOrDefault(key) + 1;
            tooMany = _pinsAsked[key] > InstallRules.MaxPinsPerCode;
        }
        if (tooMany)
        {
            await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.override.requested", agent.MachineName, $"refused (too many PINs for this code): {req.FileName}", false), ct);
            return (new(false, InstallReasons.Blocked), null, null);
        }
        var pin = InstallRules.NewCode();
        lock (_gate) _pins[(agent.Id, Sha(req.Sha256))] = new PinEntry(InstallRules.Hash(agent.Id, pin), clock.GetUtcNow() + InstallRules.PinLifetime);
        await audit.AppendAsync(new AuditEvent(entry.IssuedTo, "install.override.requested", agent.MachineName,
            $"{req.FileName} sha256 {Sha(req.Sha256)} threat {req.Threat}", true), ct);
        return (new(true, null), pin, entry.IssuedTo);
    }

    public async Task ReportAsync(AgentRecord agent, InstallResultReport r, CancellationToken ct)
    {
        var sha = Sha(r.Sha256);
        string? by;
        bool overridden;
        lock (_gate)
        {
            by = _codes.TryGetValue(agent.Id, out var e) ? e.IssuedTo : null;
            overridden = _overridden.Remove((agent.Id, sha));
        }
        var detail = $"{r.FileName} sha256 {sha} outcome {r.Outcome} exit {r.ExitCode?.ToString() ?? "-"}" + (overridden ? " (antivirus overridden)" : "");
        await audit.AppendAsync(new AuditEvent(by ?? $"agent:{agent.MachineName}", "install.run", agent.MachineName, detail, r.Outcome == "finished"), ct);
        if (overridden)
            alerts.Raise($"install-override:{agent.Id}", Severity.Warning, "security",
                $"{agent.MachineName}: antivirus overridden to install {r.FileName}", $"{detail}. By {by ?? "unknown"}.", agent.MachineName);
    }
}
