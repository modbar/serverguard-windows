using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace ServerGuard.AppControl;

/// <summary>Kinds of allow rule.</summary>
public static class AppControlRuleKinds
{
    /// <summary>Everything signed by this publisher (certificate issuer + publisher name). Survives updates.</summary>
    public const string Publisher = "publisher";
    /// <summary>Exactly this file (Authenticode SHA-256 / SHA-1 hash). Breaks on every update.</summary>
    public const string Hash = "hash";
    /// <summary>A folder or file path (wildcards allowed). Only safe for folders normal users cannot write to.</summary>
    public const string Path = "path";

    public static readonly IReadOnlyList<string> All = [Publisher, Hash, Path];
}

public sealed record AppControlRule(
    Guid Id, string Kind, string Name, string? Publisher, string? Issuer, string? IssuerTbs, string? Sha256, string? Sha1, string? Path,
    string AddedBy, DateTimeOffset AddedUtc, string? Note = null);

public sealed record PolicyBuildOptions(Guid PolicyId, int Version, bool Audit, bool AllowProgramFiles, bool UseIsg);

/// <summary>
/// Turns Microsoft's "Default Windows" example policy (Windows, its drivers, Store apps and Microsoft-signed programs)
/// into the ServerGuard base policy: our policy id, audit or enforce, recovery-friendly options and the allow rules IT added.
/// Pure XML work, unit-tested; the server compiles the result to a .cip with ConvertFrom-CIPolicy.
/// </summary>
public static partial class AppControlPolicyBuilder
{
    public static readonly XNamespace Ns = "urn:schemas-microsoft-com:sipolicy";
    public const string PolicyName = "ServerGuard App Control";

    public const string AuditOption = "Enabled:Audit Mode";
    public const string UnsignedOption = "Enabled:Unsigned System Integrity Policy";
    public const string IsgOption = "Enabled:Intelligent Security Graph Authorization";
    public const string InvalidateEasOption = "Enabled:Invalidate EAs on Reboot";

    /// <summary>Always on: unsigned (so deleting the file removes it), F8 recovery menu, boot falls back to audit if a boot driver is blocked, no restart for updates.</summary>
    public static readonly IReadOnlyList<string> AlwaysOptions =
        [UnsignedOption, "Enabled:Advanced Boot Options Menu", "Enabled:Boot Audit On Failure", "Enabled:Update Policy No Reboot", "Enabled:UMCI"];

    /// <summary>Program Files: admin-only folders, so a path rule is safe (WDAC also re-checks that the file is not user-writable).</summary>
    public static readonly IReadOnlyList<string> ProgramFilesPaths = [@"%OSDRIVE%\Program Files\*", @"%OSDRIVE%\Program Files (x86)\*"];

    public static string Build(string templateXml, PolicyBuildOptions o, IReadOnlyList<AppControlRule> rules)
    {
        var doc = XDocument.Parse(templateXml);
        var root = doc.Root ?? throw new InvalidOperationException("The template policy is empty.");
        if (root.Name != Ns + "SiPolicy") throw new InvalidOperationException("The template is not an App Control (SiPolicy) file.");

        // ---- identity: multiple-policy format base policy with our id ----
        var id = "{" + o.PolicyId.ToString().ToUpperInvariant() + "}";
        root.SetAttributeValue("PolicyType", "Base Policy");
        root.Element(Ns + "PolicyTypeID")?.Remove();
        Child(root, "VersionEx", null).Value = $"10.0.{o.Version.ToString(CultureInfo.InvariantCulture)}.0";
        var platform = root.Element(Ns + "PlatformID");
        var policyId = root.Element(Ns + "PolicyID");
        if (policyId is null) { policyId = new XElement(Ns + "PolicyID"); (platform ?? root.Element(Ns + "VersionEx")!).AddAfterSelf(policyId); }
        policyId.Value = id;
        var baseId = root.Element(Ns + "BasePolicyID");
        if (baseId is null) { baseId = new XElement(Ns + "BasePolicyID"); policyId.AddAfterSelf(baseId); }
        baseId.Value = id;

        // ---- options ----
        var rulesEl = Child(root, "Rules", baseId);
        var wanted = new List<string>(AlwaysOptions);
        if (o.Audit) wanted.Add(AuditOption);
        if (o.UseIsg) { wanted.Add(IsgOption); wanted.Add(InvalidateEasOption); }
        foreach (var r in rulesEl.Elements(Ns + "Rule").ToList())
        {
            var opt = r.Element(Ns + "Option")?.Value;
            if (opt is AuditOption or IsgOption or InvalidateEasOption && !wanted.Contains(opt)) r.Remove();
        }
        var have = rulesEl.Elements(Ns + "Rule").Select(r => r.Element(Ns + "Option")?.Value).ToHashSet(StringComparer.Ordinal);
        foreach (var w in wanted.Where(w => !have.Contains(w))) rulesEl.Add(new XElement(Ns + "Rule", new XElement(Ns + "Option", w)));

        // ---- allow rules ----
        var fileRules = Child(root, "FileRules", rulesEl);
        var signers = Child(root, "Signers", fileRules);
        var scenario = root.Element(Ns + "SigningScenarios")?.Elements(Ns + "SigningScenario").FirstOrDefault(s => (string?)s.Attribute("Value") == "12")
            ?? throw new InvalidOperationException("The template has no user-mode signing scenario (12).");
        var product = scenario.Element(Ns + "ProductSigners") ?? AddFirst(scenario, new XElement(Ns + "ProductSigners"));

        var n = 0;
        void AllowFile(string friendly, string attr, string value)
        {
            var ruleId = $"ID_ALLOW_SG_{++n}";
            fileRules.Add(new XElement(Ns + "Allow", new XAttribute("ID", ruleId), new XAttribute("FriendlyName", friendly), new XAttribute(attr, value)));
            FileRulesRef(product).Add(new XElement(Ns + "FileRuleRef", new XAttribute("RuleID", ruleId)));
        }

        if (o.AllowProgramFiles)
            foreach (var p in ProgramFilesPaths) AllowFile("ServerGuard: " + p, "FilePath", p);

        var s = 0;
        foreach (var r in rules)
        {
            var friendly = "ServerGuard: " + r.Name;
            switch (r.Kind)
            {
                case AppControlRuleKinds.Path:
                    AllowFile(friendly, "FilePath", r.Path!);
                    break;
                case AppControlRuleKinds.Hash:
                    if (r.Sha256 is { } h256) AllowFile(friendly + " (SHA256)", "Hash", h256.ToUpperInvariant());
                    if (r.Sha1 is { } h1) AllowFile(friendly + " (SHA1)", "Hash", h1.ToUpperInvariant());
                    break;
                case AppControlRuleKinds.Publisher:
                    var signerId = $"ID_SIGNER_SG_{++s}";
                    var signer = new XElement(Ns + "Signer", new XAttribute("ID", signerId), new XAttribute("Name", r.Issuer ?? r.Name),
                        new XElement(Ns + "CertRoot", new XAttribute("Type", "TBS"), new XAttribute("Value", r.IssuerTbs!.ToUpperInvariant())));
                    if (r.Publisher is { Length: > 0 } pub) signer.Add(new XElement(Ns + "CertPublisher", new XAttribute("Value", pub)));
                    signers.Add(signer);
                    AllowedSigners(product).Add(new XElement(Ns + "AllowedSigner", new XAttribute("SignerId", signerId)));
                    Child(root, "CiSigners", root.Element(Ns + "UpdatePolicySigners") ?? root.Element(Ns + "SigningScenarios"))
                        .Add(new XElement(Ns + "CiSigner", new XAttribute("SignerId", signerId)));
                    break;
            }
        }

        // ---- name shown by CiTool / event logs ----
        var settings = Child(root, "Settings", null);
        foreach (var old in settings.Elements(Ns + "Setting").Where(x => (string?)x.Attribute("Provider") == "PolicyInfo").ToList()) old.Remove();
        settings.Add(Info("Name", PolicyName), Info("Id", $"ServerGuard.{o.Version.ToString(CultureInfo.InvariantCulture)}"));

        return doc.Declaration is null ? doc.ToString() : doc.Declaration + Environment.NewLine + doc;
    }

    private static XElement Info(string name, string value) =>
        new(Ns + "Setting", new XAttribute("Provider", "PolicyInfo"), new XAttribute("Key", "Information"), new XAttribute("ValueName", name),
            new XElement(Ns + "Value", new XElement(Ns + "String", value)));

    /// <summary>Gets a direct child, creating it after <paramref name="after"/> (or at the end) when missing.</summary>
    private static XElement Child(XElement parent, string name, XElement? after)
    {
        if (parent.Element(Ns + name) is { } e) return e;
        e = new XElement(Ns + name);
        if (after is not null) after.AddAfterSelf(e); else parent.Add(e);
        return e;
    }

    private static XElement AddFirst(XElement parent, XElement child) { parent.AddFirst(child); return child; }

    // ProductSigners children order: AllowedSigners, DeniedSigners, FileRulesRef
    private static XElement AllowedSigners(XElement product) =>
        product.Element(Ns + "AllowedSigners") ?? AddFirst(product, new XElement(Ns + "AllowedSigners"));

    private static XElement FileRulesRef(XElement product)
    {
        if (product.Element(Ns + "FileRulesRef") is { } e) return e;
        e = new XElement(Ns + "FileRulesRef");
        product.Add(e);
        return e;
    }

    // ---------------- validation of rule input ----------------

    [GeneratedRegex("^[0-9A-Fa-f]{40}$|^[0-9A-Fa-f]{64}$|^[0-9A-Fa-f]{96}$|^[0-9A-Fa-f]{128}$")]
    private static partial Regex TbsRx();

    [GeneratedRegex("^[0-9A-Fa-f]{64}$")]
    private static partial Regex Sha256Rx();

    [GeneratedRegex("^[0-9A-Fa-f]{40}$")]
    private static partial Regex Sha1Rx();

    /// <summary>Throws ArgumentException with a readable message when a rule cannot go into a policy.</summary>
    public static void Validate(AppControlRule r)
    {
        if (string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 200) throw new ArgumentException("Give the rule a name (up to 200 characters).");
        if (HasControl(r.Name) || HasControl(r.Publisher) || HasControl(r.Issuer) || HasControl(r.Path)) throw new ArgumentException("The rule contains invalid characters.");
        switch (r.Kind)
        {
            case AppControlRuleKinds.Publisher:
                if (r.IssuerTbs is null || !TbsRx().IsMatch(r.IssuerTbs)) throw new ArgumentException("A publisher rule needs the issuer certificate's TBS hash (from a blocked-program event).");
                if (string.IsNullOrWhiteSpace(r.Publisher)) throw new ArgumentException("A publisher rule needs the publisher name.");
                break;
            case AppControlRuleKinds.Hash:
                if (r.Sha256 is null && r.Sha1 is null) throw new ArgumentException("A hash rule needs the file's SHA-256 hash.");
                if (r.Sha256 is not null && !Sha256Rx().IsMatch(r.Sha256)) throw new ArgumentException("The SHA-256 hash must be 64 hexadecimal characters.");
                if (r.Sha1 is not null && !Sha1Rx().IsMatch(r.Sha1)) throw new ArgumentException("The SHA-1 hash must be 40 hexadecimal characters.");
                break;
            case AppControlRuleKinds.Path:
                var p = r.Path?.Trim() ?? "";
                if (p.Length is < 4 or > 260) throw new ArgumentException("Give a full path, e.g. %OSDRIVE%\\Apps\\Accounting\\*.");
                if (!(p.StartsWith('%') || (p.Length > 2 && p[1] == ':') || p.StartsWith(@"\\", StringComparison.Ordinal))) throw new ArgumentException("The path must be a full path (C:\\..., %OSDRIVE%\\... or \\\\server\\share\\...).");
                if (p is "*" or @"C:\*" or @"%OSDRIVE%\*" || p.EndsWith(@":\*", StringComparison.Ordinal)) throw new ArgumentException("Allowing a whole drive would switch App Control off.");
                if (UserWritable(p)) throw new ArgumentException("Users can write to this folder, so anyone could put a program there. Use a publisher or hash rule instead.");
                break;
            default:
                throw new ArgumentException("Unknown rule type.");
        }
    }

    /// <summary>Folders every user can write to: path rules there would let anyone run anything.</summary>
    public static bool UserWritable(string path)
    {
        var p = path.Replace('/', '\\').ToUpperInvariant();
        string[] bad = [@"\USERS\", @"%USERPROFILE%", @"%APPDATA%", @"%LOCALAPPDATA%", @"%TEMP%", @"%TMP%", @"\WINDOWS\TEMP\", @"\PROGRAMDATA\", @"%PROGRAMDATA%", @"\$RECYCLE.BIN\"];
        return bad.Any(b => p.Contains(b, StringComparison.Ordinal));
    }

    private static bool HasControl(string? s) => s is not null && s.Any(char.IsControl);
}
