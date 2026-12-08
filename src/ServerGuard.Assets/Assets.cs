using System.Globalization;
using System.Text;
using ServerGuard.Core.Agents;

namespace ServerGuard.Assets;

public static class AssetKinds
{
    public const string Laptop = "laptop", Desktop = "desktop", Server = "server", Vm = "vm", Printer = "printer",
        Network = "network", Phone = "phone", Monitor = "monitor", Other = "other";

    public static readonly IReadOnlyList<string> All = [Laptop, Desktop, Server, Vm, Printer, Network, Phone, Monitor, Other];
}

public static class AssetStatuses
{
    public const string InUse = "in-use", InStock = "in-stock", Repair = "repair", Retired = "retired", Lost = "lost";

    public static readonly IReadOnlyList<string> All = [InUse, InStock, Repair, Retired, Lost];

    /// <summary>Retired and lost devices no longer need warranty or collection alerts.</summary>
    public static bool Active(string status) => status is not (Retired or Lost);
}

/// <summary>One line of a device's history: created, assigned, returned, edited, imported...</summary>
public sealed record AssetEvent(DateTimeOffset At, string By, string What, string? Detail);

public sealed class Asset
{
    public Guid Id { get; set; } = Guid.NewGuid();
    /// <summary>The label stuck on the device (e.g. IT-0042). Unique.</summary>
    public string Tag { get; set; } = "";
    public string Name { get; set; } = "";
    public string Kind { get; set; } = AssetKinds.Other;
    public string Status { get; set; } = AssetStatuses.InStock;
    public string? Manufacturer { get; set; }
    public string? Model { get; set; }
    public string? SerialNumber { get; set; }
    /// <summary>Computer name: links the asset to its agent (live hardware, who is logged on, helpdesk tickets).</summary>
    public string? ComputerName { get; set; }
    /// <summary>The employee who holds it (sAMAccountName).</summary>
    public string? Holder { get; set; }
    public string? HolderName { get; set; }
    public DateTimeOffset? AssignedUtc { get; set; }
    public string? Department { get; set; }
    public string? Location { get; set; }
    public string? Supplier { get; set; }
    public string? InvoiceNumber { get; set; }
    public DateOnly? PurchaseDate { get; set; }
    public decimal? Cost { get; set; }
    public DateOnly? WarrantyEnds { get; set; }
    public string? Notes { get; set; }
    public DateTimeOffset CreatedUtc { get; set; }
    public DateTimeOffset UpdatedUtc { get; set; }
    public List<AssetEvent> History { get; set; } = [];
}

/// <param name="WarrantyMonths">Instead of WarrantyEnds: the warranty length from the purchase date.</param>
public sealed record AssetRequest(
    string? Tag, string Name, string? Kind, string? Status, string? Manufacturer, string? Model, string? SerialNumber, string? ComputerName,
    string? Holder, string? HolderName, string? Department, string? Location, string? Supplier, string? InvoiceNumber,
    DateOnly? PurchaseDate, decimal? Cost, DateOnly? WarrantyEnds, string? Notes, int? WarrantyMonths = null);

public sealed record AssignRequest(string Holder, string? HolderName, string? Department, string? Location, string? Note);

public sealed record ReturnRequest(string? Status, string? Note);

/// <param name="WarnDays">Alert this many days before a warranty ends.</param>
/// <param name="TagPrefix">New asset tags: prefix + number (IT-0001).</param>
public sealed record AssetSettings(int WarnDays = 60, bool Alerts = true, string TagPrefix = "IT-", string Currency = "EGP");

public static class WarrantyStates
{
    public const string None = "none", Ok = "ok", Expiring = "expiring", Expired = "expired";
}

/// <summary>What the agent on the linked computer reports right now.</summary>
/// <param name="SerialMismatch">The firmware serial differs from the register: the board or the whole device was swapped.</param>
public sealed record AssetLive(Guid AgentId, string MachineName, bool Online, DateTimeOffset? LastSeenUtc, string? Os,
    IReadOnlyList<string> LoggedOnUsers, HardwareInfo? Hardware, bool SerialMismatch);

/// <param name="CollectFrom">The holder left the company (offboarded) and still has the device.</param>
public sealed record AssetView(Asset Asset, string Warranty, int? WarrantyDaysLeft, AssetLive? Live, string? CollectFrom);

/// <summary>A computer with the agent that is not in the register yet.</summary>
public sealed record DiscoveredDevice(Guid AgentId, string MachineName, bool Online, DateTimeOffset? LastSeenUtc, string? Os,
    HardwareInfo? Hardware, string? LoggedOnUser);

public sealed record AssetSummary(
    int Total, IReadOnlyDictionary<string, int> ByStatus, IReadOnlyDictionary<string, int> ByKind,
    int WarrantyExpiring, int WarrantyExpired, int NoWarrantyDate, int ToCollect, int InUseWithoutHolder, int Discovered,
    int SerialMismatches, decimal TotalCost);

public sealed record AssetOverview(AssetSettings Settings, AssetSummary Summary, IReadOnlyList<AssetView> Assets, IReadOnlyList<DiscoveredDevice> Discovered);

public sealed record ImportResult(int Added, int Updated, IReadOnlyList<string> Errors);

/// <summary>Someone who left the company (from the offboarding history).</summary>
public sealed record Departure(string User, DateTimeOffset At);

/// <summary>Pure rules: warranty state, CSV in and out, tags (unit-tested).</summary>
public static class AssetRules
{
    public static (string State, int? DaysLeft) Warranty(DateOnly? ends, DateOnly today, int warnDays)
    {
        if (ends is not { } e) return (WarrantyStates.None, null);
        var left = e.DayNumber - today.DayNumber;
        return (left < 0 ? WarrantyStates.Expired : left <= warnDays ? WarrantyStates.Expiring : WarrantyStates.Ok, left);
    }

    public static string NextTag(string prefix, IEnumerable<string> existing)
    {
        var max = 0;
        foreach (var t in existing)
            if (t.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && int.TryParse(t.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var n))
                max = Math.Max(max, n);
        return prefix + (max + 1).ToString("D4", CultureInfo.InvariantCulture);
    }

    public static readonly IReadOnlyList<string> Columns =
    [
        "Tag", "Name", "Kind", "Status", "Manufacturer", "Model", "SerialNumber", "ComputerName", "Holder", "HolderName",
        "Department", "Location", "Supplier", "InvoiceNumber", "PurchaseDate", "Cost", "WarrantyEnds", "Notes",
    ];

    /// <summary>CSV for Excel: UTF-8 BOM (Arabic shows correctly), quoted cells, formulas neutralised.</summary>
    public static string ToCsv(IEnumerable<Asset> assets)
    {
        var sb = new StringBuilder("﻿");
        sb.AppendLine(string.Join(',', Columns));
        foreach (var a in assets)
        {
            string?[] cells =
            [
                a.Tag, a.Name, a.Kind, a.Status, a.Manufacturer, a.Model, a.SerialNumber, a.ComputerName, a.Holder, a.HolderName,
                a.Department, a.Location, a.Supplier, a.InvoiceNumber, a.PurchaseDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                a.Cost?.ToString(CultureInfo.InvariantCulture), a.WarrantyEnds?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), a.Notes,
            ];
            sb.AppendLine(string.Join(',', cells.Select(Cell)));
        }
        return sb.ToString();
    }

    private static string Cell(string? v)
    {
        v ??= "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v; // no formula runs when the file is opened in Excel
        return v.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : v;
    }

    /// <summary>Parses CSV (comma or semicolon, quoted cells, BOM). Returns rows of cells.</summary>
    public static List<List<string>> ParseCsv(string text)
    {
        text = text.TrimStart('﻿');
        var firstLine = text.Split('\n', 2)[0];
        var sep = firstLine.Count(c => c == ';') > firstLine.Count(c => c == ',') ? ';' : ',';
        var rows = new List<List<string>>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else cell.Append(c);
            }
            else if (c == '"' && cell.Length == 0) quoted = true;
            else if (c == sep) { row.Add(cell.ToString()); cell.Clear(); }
            else if (c == '\n')
            {
                row.Add(cell.ToString().TrimEnd('\r'));
                cell.Clear();
                if (row.Any(x => x.Length > 0)) rows.Add(row);
                row = [];
            }
            else cell.Append(c);
        }
        row.Add(cell.ToString().TrimEnd('\r'));
        if (row.Any(x => x.Length > 0)) rows.Add(row);
        return rows;
    }

    private static readonly string[] DateFormats = ["yyyy-MM-dd", "yyyy/MM/dd", "d/M/yyyy", "dd/MM/yyyy", "d-M-yyyy", "dd-MM-yyyy", "d.M.yyyy"];

    public static DateOnly? ParseDate(string? s, string column)
    {
        s = s?.Trim().TrimStart('\'');
        if (string.IsNullOrEmpty(s)) return null;
        if (DateOnly.TryParseExact(s, DateFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)) return d;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt)) return DateOnly.FromDateTime(dt);
        throw new ArgumentException($"{column}: '{s}' is not a date (use yyyy-MM-dd).");
    }

    /// <summary>A CSV row as a request (unknown columns are ignored, missing ones are null).</summary>
    public static AssetRequest RowToRequest(IReadOnlyList<string> header, IReadOnlyList<string> row)
    {
        string? V(string col)
        {
            var i = -1;
            for (var j = 0; j < header.Count; j++)
                if (string.Equals(header[j].Trim().Replace(" ", "", StringComparison.Ordinal), col, StringComparison.OrdinalIgnoreCase)) { i = j; break; }
            var v = i >= 0 && i < row.Count ? row[i].Trim() : null;
            if (v is { Length: > 1 } && v[0] == '\'' && v[1] is '=' or '+' or '-' or '@') v = v[1..]; // undo the export's formula guard
            return string.IsNullOrEmpty(v) ? null : v;
        }
        decimal? cost = null;
        if (V("Cost") is { } c)
            cost = decimal.TryParse(c.Replace(",", "", StringComparison.Ordinal), NumberStyles.Number, CultureInfo.InvariantCulture, out var d)
                ? d : throw new ArgumentException($"Cost: '{c}' is not a number.");
        return new AssetRequest(V("Tag"), V("Name") ?? V("ComputerName") ?? V("Model") ?? "", V("Kind")?.ToLowerInvariant(), V("Status")?.ToLowerInvariant(),
            V("Manufacturer"), V("Model"), V("SerialNumber") ?? V("Serial"), V("ComputerName"), V("Holder"), V("HolderName"),
            V("Department"), V("Location"), V("Supplier"), V("InvoiceNumber") ?? V("Invoice"),
            ParseDate(V("PurchaseDate"), "PurchaseDate"), cost, ParseDate(V("WarrantyEnds"), "WarrantyEnds"), V("Notes"));
    }
}
