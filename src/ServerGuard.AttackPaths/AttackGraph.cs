namespace ServerGuard.AttackPaths;

// ---------------- raw snapshot (from LDAP, or built by hand in tests) ----------------

/// <summary>One allow ACE that applies to the object itself (inherit-only ACEs and ACEs for other object types already dropped).</summary>
/// <param name="Rights">ActiveDirectoryRights flags.</param>
/// <param name="ObjectType">Property / extended right / child class GUID, or null for "all".</param>
public sealed record AdAce(string TrusteeSid, int Rights, Guid? ObjectType);

/// <param name="Key">objectSid for security principals, otherwise the distinguished name.</param>
/// <param name="Class">user, group, computer, gmsa, ou, container, domain, gpo, fsp.</param>
/// <param name="Members">Member DNs (groups).</param>
/// <param name="GpLinks">GPO DNs linked here and not disabled (OUs / domain).</param>
public sealed record AdObject(
    string Key, string Dn, string Name, string Class, string? Sid = null, int Uac = 0, int PrimaryGroupId = 0,
    IReadOnlyList<string>? Members = null, IReadOnlyList<string>? Spns = null, IReadOnlyList<string>? DelegateTo = null,
    IReadOnlyList<string>? GpLinks = null, string? OwnerSid = null, IReadOnlyList<AdAce>? Aces = null);

/// <param name="Sessions">(computer name, user sAMAccountName) from the agents' logged-on users.</param>
public sealed record AdSnapshot(string DomainDn, string DomainSid, string DomainName, IReadOnlyList<AdObject> Objects, IReadOnlyList<(string Computer, string User)> Sessions);

// ---------------- results ----------------

public static class EdgeKinds
{
    public const string MemberOf = "MemberOf", GenericAll = "GenericAll", GenericWrite = "GenericWrite", WriteDacl = "WriteDacl", WriteOwner = "WriteOwner",
        Owns = "Owns", AddMember = "AddMember", AddSelf = "AddSelf", ForceChangePassword = "ForceChangePassword", AllExtendedRights = "AllExtendedRights",
        WriteSpn = "WriteSPN", AddKeyCredentialLink = "AddKeyCredentialLink", WriteRbcd = "WriteRBCD", WriteGpLink = "WriteGPLink", DcSync = "DCSync",
        GpLink = "GPLink", Contains = "Contains", HasSession = "HasSession", Unconstrained = "UnconstrainedDelegation", AllowedToDelegate = "AllowedToDelegate",
        Kerberoast = "Kerberoast", AsRepRoast = "AsRepRoast";
}

public sealed record PathStep(string From, string FromClass, string Edge, string To, string ToClass);

public sealed record ExposedPrincipal(string Name, string Class, string Key, bool Enabled, bool Broad, int Hops, IReadOnlyList<PathStep> Path);

public static class FindingKinds
{
    public const string DcSync = "dcsync", Tier0Session = "tier0-session", Unconstrained = "unconstrained", Tier0Kerberoastable = "tier0-kerberoastable",
        Tier0AsRep = "tier0-asrep";
}

public sealed record AttackFinding(string Kind, string Severity, string Subject, string? Object);

public sealed record GraphResult(int Nodes, int Edges, int Tier0, IReadOnlyList<ExposedPrincipal> Exposed, IReadOnlyList<AttackFinding> Findings, IReadOnlyList<string> Tier0Names);

/// <summary>
/// Builds a who-can-take-over-what graph from an AD snapshot (group membership, AD permissions, GPO links, delegation,
/// logged-on admins) and finds, for every account, the shortest chain of steps to Tier 0 (domain admins, DCs, the domain
/// itself). Pure and deterministic; unit-tested with hand-made snapshots.
/// </summary>
public static class AttackGraph
{
    // ActiveDirectoryRights
    private const int Self = 0x8, WriteProperty = 0x20, ExtendedRight = 0x100, WriteDac = 0x40000, WriteOwn = 0x80000;
    private const int GenericWriteMask = 0x20028; // ReadControl | WriteProperty | Self
    private const int GenericAllMask = 0xF01FF;

    public static readonly Guid MemberAttr = new("bf9679c0-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid SpnAttr = new("f3a64788-5306-11d1-a9c5-0000f80367c1");
    public static readonly Guid KeyCredentialLink = new("5b47d60f-6090-40b2-9f37-2a4de88f3063");
    public static readonly Guid RbcdAttr = new("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79");
    public static readonly Guid GpLinkAttr = new("f30e3bbe-9ff0-11d1-b603-0000f80367c1");
    public static readonly Guid ForceChangePassword = new("00299570-246d-11d0-a768-00aa006e0529");
    public static readonly Guid GetChanges = new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid GetChangesAll = new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");

    private const int UacDisabled = 0x2, UacTrustedForDelegation = 0x80000, UacDontReqPreauth = 0x400000;

    /// <summary>Trustees that are not attackers (the object itself, creator placeholder).</summary>
    private static readonly HashSet<string> IgnoredTrustees = ["S-1-3-0", "S-1-5-10"];

    /// <summary>Broad groups: a path from one of these means every user (or every computer) can take over the domain.</summary>
    public static IReadOnlyList<string> BroadSids(string domainSid) => ["S-1-1-0", "S-1-5-11", "S-1-5-7", "S-1-5-32-545", domainSid + "-513", domainSid + "-515"];

    /// <summary>Tier 0 groups by SID: members of these control the domain.</summary>
    public static IReadOnlyList<string> Tier0GroupSids(string domainSid) =>
    [
        domainSid + "-512", domainSid + "-516", domainSid + "-518", domainSid + "-519", domainSid + "-526", domainSid + "-527",
        "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-5-9", "S-1-5-18",
    ];

    private sealed record Edge(string From, string To, string Kind);

    public static GraphResult Analyze(AdSnapshot snap, int maxExposed = 500)
    {
        var objects = new Dictionary<string, AdObject>(StringComparer.OrdinalIgnoreCase);
        foreach (var o in snap.Objects) objects.TryAdd(o.Key, o);
        var byDn = new Dictionary<string, AdObject>(StringComparer.OrdinalIgnoreCase);
        foreach (var o in snap.Objects) byDn.TryAdd(o.Dn, o);
        var bySam = new Dictionary<string, AdObject>(StringComparer.OrdinalIgnoreCase);
        foreach (var o in snap.Objects.Where(o => o.Class is "user" or "computer" or "gmsa")) bySam.TryAdd(o.Name, o);

        string NameOf(string key) => objects.TryGetValue(key, out var o) ? o.Name : WellKnownName(key, snap.DomainSid) ?? key;
        string ClassOf(string key) => objects.TryGetValue(key, out var o) ? o.Class : key.StartsWith("S-1-", StringComparison.Ordinal) ? "group" : "?";

        var edges = new List<Edge>();
        var broadSet = new HashSet<string>(BroadSids(snap.DomainSid), StringComparer.OrdinalIgnoreCase);
        void Add(string from, string to, string kind)
        {
            if (string.Equals(from, to, StringComparison.OrdinalIgnoreCase)) return;
            // Everyone is in the broad groups: those memberships are implied, and listing every user behind a broad group
            // would only repeat the broad group's own (already reported) path.
            if (kind == EdgeKinds.MemberOf && broadSet.Contains(to)) return;
            edges.Add(new Edge(from, to, kind));
        }

        // ---- membership ----
        foreach (var g in snap.Objects.Where(o => o.Class == "group"))
            foreach (var m in g.Members ?? [])
                if (byDn.TryGetValue(m, out var mo)) Add(mo.Key, g.Key, EdgeKinds.MemberOf);
        foreach (var o in snap.Objects.Where(o => o.PrimaryGroupId > 0 && o.Sid is not null))
            Add(o.Key, $"{snap.DomainSid}-{o.PrimaryGroupId}", EdgeKinds.MemberOf);

        // ---- permissions ----
        var dcsync = new Dictionary<string, (bool Changes, bool All)>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in snap.Objects)
        {
            if (t.OwnerSid is { } owner && !IgnoredTrustees.Contains(owner) && t.Class != "fsp") Add(owner, t.Key, EdgeKinds.Owns);
            foreach (var ace in t.Aces ?? [])
            {
                if (IgnoredTrustees.Contains(ace.TrusteeSid)) continue;
                foreach (var kind in Rights(ace, t)) Add(ace.TrusteeSid, t.Key, kind);
                if (t.Class == "domain" && (ace.Rights & ExtendedRight) != 0)
                {
                    var cur = dcsync.GetValueOrDefault(ace.TrusteeSid);
                    if (ace.ObjectType is null) cur = (true, true);
                    else if (ace.ObjectType == GetChanges) cur.Changes = true;
                    else if (ace.ObjectType == GetChangesAll) cur.All = true;
                    dcsync[ace.TrusteeSid] = cur;
                }
            }
        }
        var domainKey = objects.Values.FirstOrDefault(o => o.Class == "domain")?.Key ?? snap.DomainDn;
        foreach (var (sid, r) in dcsync.Where(kv => kv.Value is { Changes: true, All: true })) Add(sid, domainKey, EdgeKinds.DcSync);

        // ---- containers and GPOs ----
        foreach (var o in snap.Objects)
            if (ParentDn(o.Dn) is { } parent && byDn.TryGetValue(parent, out var p) && p.Class is "ou" or "container" or "domain")
                Add(p.Key, o.Key, EdgeKinds.Contains);
        foreach (var c in snap.Objects.Where(o => o.GpLinks is { Count: > 0 }))
            foreach (var gpoDn in c.GpLinks!)
                if (byDn.TryGetValue(gpoDn, out var gpo)) Add(gpo.Key, c.Key, EdgeKinds.GpLink);

        // ---- delegation, roasting, sessions ----
        var dcs = snap.Objects.Where(IsDc).ToList();
        foreach (var o in snap.Objects.Where(o => (o.Uac & UacTrustedForDelegation) != 0 && !IsDc(o) && (o.Uac & UacDisabled) == 0))
            Add(o.Key, domainKey, EdgeKinds.Unconstrained); // coerce a DC to authenticate to it = DC ticket = domain
        foreach (var o in snap.Objects.Where(o => o.DelegateTo is { Count: > 0 }))
            foreach (var dc in dcs.Where(dc => o.DelegateTo!.Any(s => SpnHost(s) is { } h && (h.Equals(dc.Name.TrimEnd('$'), StringComparison.OrdinalIgnoreCase)
                || h.StartsWith(dc.Name.TrimEnd('$') + ".", StringComparison.OrdinalIgnoreCase)))))
                Add(o.Key, dc.Key, EdgeKinds.AllowedToDelegate);
        var domainUsers = snap.DomainSid + "-513";
        foreach (var u in snap.Objects.Where(o => o.Class == "user" && (o.Uac & UacDisabled) == 0))
        {
            if (u.Spns is { Count: > 0 } && !u.Name.Equals("krbtgt", StringComparison.OrdinalIgnoreCase)) Add(domainUsers, u.Key, EdgeKinds.Kerberoast);
            if ((u.Uac & UacDontReqPreauth) != 0) Add("S-1-1-0", u.Key, EdgeKinds.AsRepRoast);
        }
        foreach (var (computer, user) in snap.Sessions)
            if (bySam.TryGetValue(computer.TrimEnd('$') + "$", out var c) && bySam.TryGetValue(user, out var u)) Add(c.Key, u.Key, EdgeKinds.HasSession);

        // ---- Tier 0 ----
        var tier0 = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { domainKey };
        foreach (var sid in Tier0GroupSids(snap.DomainSid)) tier0.Add(sid);
        foreach (var dc in dcs) tier0.Add(dc.Key);
        foreach (var o in snap.Objects)
        {
            if (o.Dn.StartsWith("CN=AdminSDHolder,", StringComparison.OrdinalIgnoreCase)) tier0.Add(o.Key);
            if (o.Name.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) && o.Class == "user") tier0.Add(o.Key);
            if (o.Class == "ou" && o.Dn.StartsWith("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase)) tier0.Add(o.Key);
        }
        // GPOs linked to Tier 0 containers, and members of Tier 0 groups (transitively)
        foreach (var e in edges.Where(e => e.Kind == EdgeKinds.GpLink && tier0.Contains(e.To)).ToList()) tier0.Add(e.From);
        var memberOf = edges.Where(e => e.Kind == EdgeKinds.MemberOf).ToLookup(e => e.To, e => e.From, StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<string>(tier0);
        while (queue.Count > 0)
            foreach (var m in memberOf[queue.Dequeue()])
                if (!IsBroad(m, snap.DomainSid) && tier0.Add(m)) queue.Enqueue(m);

        // ---- reverse search from Tier 0: fewest steps first, then the most reliable steps (a Kerberoast only works with a
        //      weak password) — next hop toward Tier 0 for every node that can get there ----
        var incoming = edges.ToLookup(e => e.To, StringComparer.OrdinalIgnoreCase);
        var next = new Dictionary<string, Edge>(StringComparer.OrdinalIgnoreCase);
        var best = new Dictionary<string, (int Hops, int Penalty)>(StringComparer.OrdinalIgnoreCase);
        var pq = new PriorityQueue<string, (int Hops, int Penalty)>();
        foreach (var t in tier0) { best[t] = (0, 0); pq.Enqueue(t, (0, 0)); }
        while (pq.TryDequeue(out var n, out var cost))
        {
            if (best[n] != cost) continue; // stale entry
            foreach (var e in incoming[n])
            {
                if (tier0.Contains(e.From)) continue;
                var c = (cost.Hops + 1, cost.Penalty + Penalty(e.Kind));
                if (best.TryGetValue(e.From, out var old) && old.CompareTo(c) <= 0) continue;
                best[e.From] = c;
                next[e.From] = e;
                pq.Enqueue(e.From, c);
            }
        }
        var dist = best.ToDictionary(kv => kv.Key, kv => kv.Value.Hops, StringComparer.OrdinalIgnoreCase);

        IReadOnlyList<PathStep> PathOf(string start)
        {
            var steps = new List<PathStep>();
            var cur = start;
            while (next.TryGetValue(cur, out var e) && steps.Count < 30)
            {
                steps.Add(new PathStep(NameOf(e.From), ClassOf(e.From), e.Kind, NameOf(e.To), ClassOf(e.To)));
                cur = e.To;
            }
            return steps;
        }

        var broad = BroadSids(snap.DomainSid);
        var candidates = dist.Keys.Where(k => !tier0.Contains(k) && (broad.Contains(k, StringComparer.OrdinalIgnoreCase)
            || objects.TryGetValue(k, out var o) && o.Class is "user" or "computer" or "group" or "gmsa"));
        var exposed = candidates
            .Select(k => new ExposedPrincipal(NameOf(k), ClassOf(k), k,
                !objects.TryGetValue(k, out var o) || (o.Uac & UacDisabled) == 0, broad.Contains(k, StringComparer.OrdinalIgnoreCase), dist[k], PathOf(k)))
            .OrderByDescending(x => x.Broad).ThenBy(x => x.Hops).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .Take(maxExposed).ToList();

        // ---- findings ----
        var findings = new List<AttackFinding>();
        foreach (var (sid, _) in dcsync.Where(kv => kv.Value is { Changes: true, All: true } && !tier0.Contains(kv.Key)))
            findings.Add(new AttackFinding(FindingKinds.DcSync, "critical", NameOf(sid), null));
        foreach (var (computer, user) in snap.Sessions)
            if (bySam.TryGetValue(user, out var u) && tier0.Contains(u.Key) && bySam.TryGetValue(computer.TrimEnd('$') + "$", out var c) && !tier0.Contains(c.Key))
                findings.Add(new AttackFinding(FindingKinds.Tier0Session, "high", u.Name, c.Name.TrimEnd('$')));
        foreach (var o in snap.Objects.Where(o => (o.Uac & UacTrustedForDelegation) != 0 && !IsDc(o) && (o.Uac & UacDisabled) == 0))
            findings.Add(new AttackFinding(FindingKinds.Unconstrained, "high", o.Name.TrimEnd('$'), null));
        foreach (var u in snap.Objects.Where(o => o.Class == "user" && tier0.Contains(o.Key) && (o.Uac & UacDisabled) == 0))
        {
            if (u.Spns is { Count: > 0 } && !u.Name.Equals("krbtgt", StringComparison.OrdinalIgnoreCase)) findings.Add(new AttackFinding(FindingKinds.Tier0Kerberoastable, "high", u.Name, null));
            if ((u.Uac & UacDontReqPreauth) != 0) findings.Add(new AttackFinding(FindingKinds.Tier0AsRep, "critical", u.Name, null));
        }

        var tier0Names = tier0.Where(k => objects.TryGetValue(k, out var o) && o.Class is "user" or "computer" or "gmsa")
            .Select(NameOf).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        return new GraphResult(objects.Count, edges.Count, tier0.Count, exposed, findings.DistinctBy(f => (f.Kind, f.Subject, f.Object)).ToList(), tier0Names);
    }

    /// <summary>Tie-break between paths of the same length: prefer certain, obvious steps.</summary>
    private static int Penalty(string kind) => kind switch
    {
        EdgeKinds.Kerberoast or EdgeKinds.AsRepRoast => 10, // needs a crackable password
        EdgeKinds.HasSession => 4, EdgeKinds.Contains => 2, EdgeKinds.Unconstrained => 3,
        _ => 0,
    };

    private static bool IsBroad(string key, string domainSid) => BroadSids(domainSid).Contains(key, StringComparer.OrdinalIgnoreCase);

    private static bool IsDc(AdObject o) => o.Class == "computer" && (o.PrimaryGroupId == 516 || (o.Uac & 0x2000) != 0); // SERVER_TRUST_ACCOUNT

    /// <summary>The attack steps an ACE gives its trustee over the target.</summary>
    public static IEnumerable<string> Rights(AdAce ace, AdObject t)
    {
        var r = ace.Rights;
        if ((r & GenericAllMask) == GenericAllMask) { yield return EdgeKinds.GenericAll; yield break; }
        if ((r & WriteDac) != 0) yield return EdgeKinds.WriteDacl;
        if ((r & WriteOwn) != 0) yield return EdgeKinds.WriteOwner;
        var writeAll = (r & WriteProperty) != 0 && ace.ObjectType is null;
        if ((r & GenericWriteMask) == GenericWriteMask || writeAll)
        {
            yield return EdgeKinds.GenericWrite;
            yield break;
        }
        if ((r & WriteProperty) != 0 && ace.ObjectType is { } p)
        {
            if (p == MemberAttr && t.Class == "group") yield return EdgeKinds.AddMember;
            else if (p == SpnAttr && t.Class == "user") yield return EdgeKinds.WriteSpn;
            else if (p == KeyCredentialLink && t.Class is "user" or "computer") yield return EdgeKinds.AddKeyCredentialLink;
            else if (p == RbcdAttr && t.Class == "computer") yield return EdgeKinds.WriteRbcd;
            else if (p == GpLinkAttr && t.Class is "ou" or "domain") yield return EdgeKinds.WriteGpLink;
        }
        if ((r & Self) != 0 && t.Class == "group" && (ace.ObjectType is null || ace.ObjectType == MemberAttr)) yield return EdgeKinds.AddSelf;
        if ((r & ExtendedRight) != 0 && t.Class is "user" or "computer" or "gmsa")
        {
            if (ace.ObjectType is null) yield return EdgeKinds.AllExtendedRights;
            else if (ace.ObjectType == ForceChangePassword) yield return EdgeKinds.ForceChangePassword;
        }
    }

    public static string? ParentDn(string dn)
    {
        for (var i = 0; i < dn.Length; i++)
        {
            if (dn[i] == '\\') { i++; continue; }
            if (dn[i] == ',') return dn[(i + 1)..];
        }
        return null;
    }

    private static string? SpnHost(string spn)
    {
        var parts = spn.Split('/');
        return parts.Length >= 2 ? parts[1].Split(':')[0] : null;
    }

    public static string? WellKnownName(string sid, string domainSid) => sid switch
    {
        "S-1-1-0" => "Everyone", "S-1-5-11" => "Authenticated Users", "S-1-5-7" => "Anonymous", "S-1-5-9" => "Enterprise Domain Controllers",
        "S-1-5-18" => "SYSTEM", "S-1-5-32-544" => "Administrators", "S-1-5-32-545" => "Users", "S-1-5-32-548" => "Account Operators",
        "S-1-5-32-549" => "Server Operators", "S-1-5-32-550" => "Print Operators", "S-1-5-32-551" => "Backup Operators",
        _ when sid == domainSid + "-512" => "Domain Admins", _ when sid == domainSid + "-513" => "Domain Users",
        _ when sid == domainSid + "-515" => "Domain Computers", _ when sid == domainSid + "-516" => "Domain Controllers",
        _ when sid == domainSid + "-518" => "Schema Admins", _ when sid == domainSid + "-519" => "Enterprise Admins",
        _ => null,
    };
}
