using System.Globalization;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Monitoring;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Assets;

/// <summary>The asset register: devices, who holds them, warranty; linked to the agents by computer name or serial.</summary>
public sealed class AssetService(AgentRegistry agents, AlertService alerts, TimeProvider clock, ILogger<AssetService> logger,
    Func<IReadOnlyList<Departure>>? departures = null)
{
    private const string Actor = "ServerGuard (assets)";
    private readonly string _file = JsonFile.PathOf("assets", "assets.json");
    private readonly string _settingsFile = JsonFile.PathOf("assets", "settings.json");
    private readonly Lock _gate = new();

    private List<Asset> Load() => JsonFile.Load<List<Asset>>(_file) ?? [];
    private void Save(List<Asset> list) => JsonFile.Save(_file, list);
    private DateOnly Today => DateOnly.FromDateTime(clock.GetLocalNow().DateTime);

    public AssetSettings Settings() => JsonFile.Load<AssetSettings>(_settingsFile) ?? new AssetSettings();

    public AssetSettings SaveSettings(AssetSettings s)
    {
        if (s.WarnDays is < 1 or > 365) throw new ArgumentException("Warn days must be 1-365.");
        var prefix = (s.TagPrefix ?? "").Trim();
        if (prefix.Length > 10 || prefix.Any(c => !char.IsLetterOrDigit(c) && c is not '-' and not '_' and not '/')) throw new ArgumentException("Tag prefix: up to 10 letters, digits, - _ /.");
        var currency = (s.Currency ?? "").Trim().ToUpperInvariant();
        if (currency.Length is not (0 or 3) || !currency.All(char.IsAsciiLetter)) throw new ArgumentException("Currency: a 3-letter code (EGP, USD...).");
        var v = s with { TagPrefix = prefix, Currency = currency.Length == 0 ? "EGP" : currency };
        lock (_gate) JsonFile.Save(_settingsFile, v);
        return v;
    }

    public IReadOnlyList<Asset> All()
    {
        lock (_gate) return Load();
    }

    public Asset Get(Guid id) => All().FirstOrDefault(a => a.Id == id) ?? throw new KeyNotFoundException("Asset not found.");

    // ---------------- editing ----------------

    private static string? Text(string? s, int max, string what)
    {
        var t = s?.Trim();
        if (string.IsNullOrEmpty(t)) return null;
        if (t.Length > max) throw new ArgumentException($"{what} is too long (max {max}).");
        if (t.Any(char.IsControl) && what != "Notes") throw new ArgumentException($"{what} contains control characters.");
        return t;
    }

    private static string? User(string? s)
    {
        var t = s?.Trim();
        if (string.IsNullOrEmpty(t)) return null;
        var slash = t.LastIndexOf('\\');
        if (slash >= 0) t = t[(slash + 1)..];
        var at = t.IndexOf('@', StringComparison.Ordinal);
        if (at > 0) t = t[..at];
        if (t.Length > 64 || t.Any(c => char.IsControl(c) || c is '"' or '/' or '[' or ']' or ':' or ';' or '|' or '=' or ',' or '+' or '*' or '?' or '<' or '>'))
            throw new ArgumentException($"'{s}' is not a valid user name.");
        return t;
    }

    /// <summary>Applies a request to an asset (new or existing) and returns what changed, for the history.</summary>
    private List<string> Apply(Asset a, AssetRequest r, List<Asset> all, AssetSettings s)
    {
        var name = Text(r.Name, 100, "Name") ?? throw new ArgumentException("Name is required.");
        var kind = (r.Kind ?? a.Kind).Trim().ToLowerInvariant();
        if (!AssetKinds.All.Contains(kind)) throw new ArgumentException($"Kind must be one of: {string.Join(", ", AssetKinds.All)}.");
        var holder = User(r.Holder);
        // A device given to someone without a status is in use.
        var status = (r.Status ?? (holder is not null && a.Holder is null && a.Status == AssetStatuses.InStock ? AssetStatuses.InUse : a.Status)).Trim().ToLowerInvariant();
        if (!AssetStatuses.All.Contains(status)) throw new ArgumentException($"Status must be one of: {string.Join(", ", AssetStatuses.All)}.");
        var tag = Text(r.Tag, 30, "Tag") ?? (a.Tag.Length > 0 ? a.Tag : AssetRules.NextTag(s.TagPrefix, all.Select(x => x.Tag)));
        if (all.Any(x => x.Id != a.Id && x.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase))) throw new ArgumentException($"Tag {tag} is already used.");
        var serial = Text(r.SerialNumber, 64, "Serial number");
        if (serial is not null && all.FirstOrDefault(x => x.Id != a.Id && serial.Equals(x.SerialNumber, StringComparison.OrdinalIgnoreCase)) is { } dup)
            throw new ArgumentException($"Serial {serial} is already registered as {dup.Tag}.");
        var computer = Text(r.ComputerName, 64, "Computer name")?.ToUpperInvariant();
        if (computer is not null && all.FirstOrDefault(x => x.Id != a.Id && computer.Equals(x.ComputerName, StringComparison.OrdinalIgnoreCase)) is { } dupPc)
            throw new ArgumentException($"Computer {computer} is already linked to {dupPc.Tag}.");
        if (r.Cost is < 0 or > 100_000_000) throw new ArgumentException("Cost is out of range.");
        if (r.WarrantyMonths is < 0 or > 240) throw new ArgumentException("Warranty months must be 0-240.");
        var purchase = r.PurchaseDate;
        if (purchase is { } p && (p.Year < 1990 || p > Today.AddDays(1))) throw new ArgumentException("Purchase date is not valid.");
        var warranty = r.WarrantyEnds ?? (r.WarrantyMonths is { } m && purchase is { } pd ? pd.AddMonths(m) : null);
        if (warranty is { } w && purchase is { } pp && w < pp) throw new ArgumentException("The warranty cannot end before the purchase date.");

        var changes = new List<string>();
        void Set<T>(string field, T current, T value, Action<T> assign)
        {
            if (EqualityComparer<T>.Default.Equals(current, value)) return;
            changes.Add($"{field}: {Show(current)} → {Show(value)}");
            assign(value);
        }
        Set("Tag", a.Tag, tag, v => a.Tag = v);
        Set("Name", a.Name, name, v => a.Name = v);
        Set("Kind", a.Kind, kind, v => a.Kind = v);
        Set("Status", a.Status, status, v => a.Status = v);
        Set("Manufacturer", a.Manufacturer, Text(r.Manufacturer, 64, "Manufacturer"), v => a.Manufacturer = v);
        Set("Model", a.Model, Text(r.Model, 100, "Model"), v => a.Model = v);
        Set("Serial", a.SerialNumber, serial, v => a.SerialNumber = v);
        Set("Computer", a.ComputerName, computer, v => a.ComputerName = v);
        if (!string.Equals(a.Holder, holder, StringComparison.OrdinalIgnoreCase)) a.AssignedUtc = holder is null ? null : clock.GetUtcNow();
        Set("Holder", a.Holder, holder, v => a.Holder = v);
        Set("Holder name", a.HolderName, holder is null ? null : Text(r.HolderName, 100, "Holder name"), v => a.HolderName = v);
        Set("Department", a.Department, Text(r.Department, 64, "Department"), v => a.Department = v);
        Set("Location", a.Location, Text(r.Location, 100, "Location"), v => a.Location = v);
        Set("Supplier", a.Supplier, Text(r.Supplier, 100, "Supplier"), v => a.Supplier = v);
        Set("Invoice", a.InvoiceNumber, Text(r.InvoiceNumber, 50, "Invoice number"), v => a.InvoiceNumber = v);
        Set("Purchased", a.PurchaseDate, purchase, v => a.PurchaseDate = v);
        Set("Cost", a.Cost, r.Cost, v => a.Cost = v);
        Set("Warranty", a.WarrantyEnds, warranty, v => a.WarrantyEnds = v);
        var notes = Text(r.Notes, 2000, "Notes");
        if (notes != a.Notes) { changes.Add("Notes"); a.Notes = notes; }
        return changes;
    }

    private static string Show(object? v) => v switch
    {
        null => "-",
        DateOnly d => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
        IFormattable n => n.ToString(null, CultureInfo.InvariantCulture),
        _ => v.ToString() ?? "-",
    };

    public Asset Save(Guid? id, AssetRequest r, string by) => Save(id, r, by, out _);

    /// <param name="changed">False when the request matched what the register already had.</param>
    public Asset Save(Guid? id, AssetRequest r, string by, out bool changed)
    {
        changed = false;
        lock (_gate)
        {
            var all = Load();
            var s = Settings();
            var now = clock.GetUtcNow();
            Asset a;
            if (id is { } existing)
            {
                a = all.FirstOrDefault(x => x.Id == existing) ?? throw new KeyNotFoundException("Asset not found.");
                var changes = Apply(a, r, all, s);
                if (changes.Count == 0) return a;
                changed = true;
                a.History.Add(new(now, by, "edited", string.Join("; ", changes)));
            }
            else
            {
                a = new Asset { CreatedUtc = now };
                Apply(a, r, all, s);
                changed = true;
                a.History.Add(new(now, by, "created", a.Holder is null ? null : $"Holder: {a.Holder}"));
                all.Add(a);
            }
            a.UpdatedUtc = now;
            Trim(a);
            Save(all);
            return a;
        }
    }

    private static void Trim(Asset a)
    {
        if (a.History.Count > 200) a.History.RemoveRange(0, a.History.Count - 200);
    }

    public bool Delete(Guid id)
    {
        lock (_gate)
        {
            var all = Load();
            if (all.RemoveAll(a => a.Id == id) == 0) return false;
            Save(all);
        }
        Check();
        return true;
    }

    /// <summary>Hands the device to an employee (status becomes in use).</summary>
    public Asset Assign(Guid id, AssignRequest r, string by)
    {
        lock (_gate)
        {
            var all = Load();
            var a = all.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Asset not found.");
            var holder = User(r.Holder) ?? throw new ArgumentException("Choose the employee.");
            if (!AssetStatuses.Active(a.Status)) throw new InvalidOperationException($"{a.Tag} is {a.Status}; change its status first.");
            var previous = a.Holder;
            a.Holder = holder;
            a.HolderName = Text(r.HolderName, 100, "Holder name");
            a.Department = Text(r.Department, 64, "Department") ?? a.Department;
            a.Location = Text(r.Location, 100, "Location") ?? a.Location;
            a.Status = AssetStatuses.InUse;
            a.AssignedUtc = a.UpdatedUtc = clock.GetUtcNow();
            var note = Text(r.Note, 500, "Note");
            a.History.Add(new(a.UpdatedUtc, by, "assigned",
                $"{(previous is null ? "" : previous + " → ")}{holder}{(a.HolderName is null ? "" : $" ({a.HolderName})")}{(note is null ? "" : " — " + note)}"));
            Trim(a);
            Save(all);
            return a;
        }
    }

    /// <summary>Takes the device back from its holder (to stock, repair, retired or lost).</summary>
    public Asset Return(Guid id, ReturnRequest r, string by)
    {
        lock (_gate)
        {
            var all = Load();
            var a = all.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("Asset not found.");
            var status = (r.Status ?? AssetStatuses.InStock).Trim().ToLowerInvariant();
            if (status == AssetStatuses.InUse || !AssetStatuses.All.Contains(status)) throw new ArgumentException("Return to: in-stock, repair, retired or lost.");
            var previous = a.Holder;
            a.Holder = a.HolderName = null;
            a.AssignedUtc = null;
            a.Status = status;
            a.UpdatedUtc = clock.GetUtcNow();
            var note = Text(r.Note, 500, "Note");
            a.History.Add(new(a.UpdatedUtc, by, "returned", $"{previous ?? "-"} → {status}{(note is null ? "" : " — " + note)}"));
            Trim(a);
            Save(all);
            return a;
        }
    }

    /// <summary>Adds a computer that runs the agent, filled in from its firmware.</summary>
    public Asset AddDiscovered(Guid agentId, string? holder, string by)
    {
        var rec = agents.Get(agentId) ?? throw new KeyNotFoundException("Agent not found.");
        var hw = rec.Hardware;
        var kind = hw?.Kind is { } k && AssetKinds.All.Contains(k) ? k : AssetKinds.Desktop;
        var name = $"{hw?.Manufacturer} {hw?.Model}".Trim();
        return Save(null, new AssetRequest(null, name.Length > 0 ? name : rec.MachineName, kind, holder is null ? AssetStatuses.InStock : AssetStatuses.InUse,
            hw?.Manufacturer, hw?.Model, hw?.SerialNumber, rec.MachineName, holder, null, null, null, null, null, null, null, null, null), by);
    }

    /// <summary>Adds or updates assets from CSV (matched by tag, then serial, then computer name).</summary>
    public ImportResult Import(string csv, string by)
    {
        var rows = AssetRules.ParseCsv(csv);
        if (rows.Count < 2) throw new ArgumentException("The file has no rows (the first row must be the column names).");
        if (rows.Count > 5001) throw new ArgumentException("Import up to 5000 rows at a time.");
        var header = rows[0];
        if (!header.Any(h => h.Trim().Equals("Name", StringComparison.OrdinalIgnoreCase) || h.Trim().Equals("SerialNumber", StringComparison.OrdinalIgnoreCase)
                || h.Trim().Equals("ComputerName", StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("The first row must hold the column names (Tag, Name, Kind, SerialNumber, ...). Export a file to see them.");
        int added = 0, updated = 0;
        var errors = new List<string>();
        for (var i = 1; i < rows.Count; i++)
        {
            try
            {
                var req = AssetRules.RowToRequest(header, rows[i]);
                var existing = All().FirstOrDefault(a =>
                    (req.Tag is { } t && a.Tag.Equals(t, StringComparison.OrdinalIgnoreCase)) ||
                    (req.SerialNumber is { } s && s.Equals(a.SerialNumber, StringComparison.OrdinalIgnoreCase)) ||
                    (req.Tag is null && req.ComputerName is { } c && c.Equals(a.ComputerName, StringComparison.OrdinalIgnoreCase)));
                if (existing is null) { Save(null, req, by); added++; }
                else
                {
                    // Columns left empty keep what the register has.
                    var merged = req with
                    {
                        Tag = req.Tag ?? existing.Tag, Kind = req.Kind ?? existing.Kind, Status = req.Status ?? existing.Status,
                        Manufacturer = req.Manufacturer ?? existing.Manufacturer, Model = req.Model ?? existing.Model,
                        SerialNumber = req.SerialNumber ?? existing.SerialNumber, ComputerName = req.ComputerName ?? existing.ComputerName,
                        Holder = req.Holder ?? existing.Holder, HolderName = req.HolderName ?? existing.HolderName,
                        Department = req.Department ?? existing.Department, Location = req.Location ?? existing.Location,
                        Supplier = req.Supplier ?? existing.Supplier, InvoiceNumber = req.InvoiceNumber ?? existing.InvoiceNumber,
                        PurchaseDate = req.PurchaseDate ?? existing.PurchaseDate, Cost = req.Cost ?? existing.Cost,
                        WarrantyEnds = req.WarrantyEnds ?? existing.WarrantyEnds, Notes = req.Notes ?? existing.Notes,
                    };
                    Save(existing.Id, merged, by, out var changed);
                    if (changed) updated++;
                }
            }
            catch (ArgumentException ex) { errors.Add($"Row {i + 1}: {ex.Message}"); }
            if (errors.Count >= 100) { errors.Add("Stopped after 100 errors."); break; }
        }
        return new ImportResult(added, updated, errors);
    }

    // ---------------- views ----------------

    private static string Key(string? s) => (s ?? "").Trim().ToUpperInvariant();

    public AssetOverview Overview()
    {
        var s = Settings();
        var all = All();
        var records = agents.List().Select(x => (Summary: x, Record: agents.Get(x.Id))).Where(x => x.Record is not null).ToList();
        var byName = records.GroupBy(x => Key(x.Summary.MachineName)).ToDictionary(g => g.Key, g => g.First());
        var bySerial = records.Where(x => x.Record!.Hardware?.SerialNumber is not null)
            .GroupBy(x => Key(x.Record!.Hardware!.SerialNumber)).ToDictionary(g => g.Key, g => g.First());
        var left = Departed();
        var linked = new HashSet<Guid>();

        var views = new List<AssetView>();
        foreach (var a in all.OrderBy(a => a.Tag, StringComparer.OrdinalIgnoreCase))
        {
            var match = a.ComputerName is { } pc && byName.TryGetValue(Key(pc), out var m1) ? m1
                : a.SerialNumber is { } sn && bySerial.TryGetValue(Key(sn), out var m2) ? m2 : default;
            AssetLive? live = null;
            if (match.Record is { } rec)
            {
                linked.Add(rec.Id);
                var hwSerial = rec.Hardware?.SerialNumber;
                live = new AssetLive(rec.Id, match.Summary.MachineName, match.Summary.Online, match.Summary.LastSeenUtc, match.Summary.Os,
                    match.Summary.LoggedOnUsers, rec.Hardware,
                    a.SerialNumber is not null && hwSerial is not null && !a.SerialNumber.Equals(hwSerial, StringComparison.OrdinalIgnoreCase));
            }
            var (state, days) = AssetRules.Warranty(a.WarrantyEnds, Today, s.WarnDays);
            views.Add(new AssetView(a, state, days, live, CollectFrom(a, left)));
        }
        var discovered = records.Where(x => !linked.Contains(x.Record!.Id))
            .Select(x => new DiscoveredDevice(x.Record!.Id, x.Summary.MachineName, x.Summary.Online, x.Summary.LastSeenUtc, x.Summary.Os, x.Record.Hardware,
                x.Summary.LoggedOnUsers.FirstOrDefault()))
            .OrderBy(d => d.MachineName, StringComparer.OrdinalIgnoreCase).ToList();

        var active = views.Where(v => AssetStatuses.Active(v.Asset.Status)).ToList();
        var summary = new AssetSummary(
            all.Count,
            AssetStatuses.All.ToDictionary(x => x, x => all.Count(a => a.Status == x)),
            AssetKinds.All.ToDictionary(x => x, x => all.Count(a => a.Kind == x)),
            active.Count(v => v.Warranty == WarrantyStates.Expiring),
            active.Count(v => v.Warranty == WarrantyStates.Expired),
            active.Count(v => v.Warranty == WarrantyStates.None),
            views.Count(v => v.CollectFrom is not null),
            all.Count(a => a.Status == AssetStatuses.InUse && a.Holder is null),
            discovered.Count,
            views.Count(v => v.Live?.SerialMismatch == true),
            all.Where(a => AssetStatuses.Active(a.Status)).Sum(a => a.Cost ?? 0));
        return new AssetOverview(s, summary, views, discovered);
    }

    /// <summary>Assets held by one employee (offboarding checklist, helpdesk).</summary>
    public IReadOnlyList<Asset> HeldBy(string user)
    {
        var u = User(user) ?? throw new ArgumentException("User is required.");
        return All().Where(a => u.Equals(a.Holder, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    public Asset? ForComputer(string computer) => All().FirstOrDefault(a => Key(computer) == Key(a.ComputerName));

    private Dictionary<string, DateTimeOffset> Departed()
    {
        var map = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var d in departures?.Invoke() ?? [])
                if (!map.TryGetValue(d.User, out var at) || d.At > at) map[d.User] = d.At;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Could not read the offboarding history");
        }
        return map;
    }

    /// <summary>The holder left after the device was handed to them: someone has to collect it.</summary>
    private static string? CollectFrom(Asset a, Dictionary<string, DateTimeOffset> left) =>
        a.Holder is { } h && AssetStatuses.Active(a.Status) && left.TryGetValue(h, out var at) && (a.AssignedUtc is null || at >= a.AssignedUtc) ? h : null;

    // ---------------- alerts ----------------

    /// <summary>Raises warranty and collection alerts; resolves the ones that no longer apply. Returns the open count.</summary>
    public int Check()
    {
        var s = Settings();
        var active = new HashSet<string>(StringComparer.Ordinal);
        if (s.Alerts)
            foreach (var v in Overview().Assets.Where(v => AssetStatuses.Active(v.Asset.Status)))
            {
                var a = v.Asset;
                var what = $"{a.Tag} {a.Name}" + (a.Holder is null ? "" : $" (held by {a.HolderName ?? a.Holder})");
                if (v.Warranty == WarrantyStates.Expiring)
                {
                    var key = $"asset:warranty:{a.Id}";
                    active.Add(key);
                    alerts.Raise(key, Severity.Warning, "assets",
                        $"Warranty of {a.Tag} ends {a.WarrantyEnds:yyyy-MM-dd} ({v.WarrantyDaysLeft} days)",
                        $"{what}. Supplier: {a.Supplier ?? "-"}; invoice: {a.InvoiceNumber ?? "-"}. Renew it or plan the replacement.", Actor);
                }
                if (v.CollectFrom is { } user)
                {
                    var key = $"asset:collect:{a.Id}";
                    active.Add(key);
                    alerts.Raise(key, Severity.Warning, "assets", $"Collect {a.Tag} from {user}: the employee left",
                        $"{what} is still registered to an offboarded account. Take it back and mark it returned.", Actor);
                }
            }
        alerts.ResolveOthers("asset:", active);
        return active.Count;
    }
}

/// <summary>Checks warranties and departed holders every hour.</summary>
public sealed class AssetWorker(AssetService assets, ILogger<AssetWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            try { assets.Check(); }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
            {
                logger.LogWarning(ex, "Asset check failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
