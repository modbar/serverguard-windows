using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security;
using System.Text;

namespace ServerGuard.Platform.Reports;

/// <summary>One table of a report (one Excel sheet, one HTML section).</summary>
public sealed record ReportTable(string Title, IReadOnlyList<string> Columns, IReadOnlyList<IReadOnlyList<object?>> Rows, string? Note = null);

/// <summary>A built report: headline figures plus tables.</summary>
public sealed record ReportDocument(string Title, DateTimeOffset At, string Server, IReadOnlyList<KeyValuePair<string, string>> Summary, IReadOnlyList<ReportTable> Tables);

/// <summary>
/// Minimal Office Open XML spreadsheet writer (no third-party package): one sheet per table, a bold header row, inline
/// strings, numbers and dates as numbers. Opens in Excel, LibreOffice and Google Sheets.
/// </summary>
public static class XlsxWriter
{
    public static byte[] Build(ReportDocument doc)
    {
        var sheets = new List<(string Name, ReportTable Table)>();
        var summary = new ReportTable("Summary", ["Item", "Value"], doc.Summary.Select(kv => (IReadOnlyList<object?>)[kv.Key, kv.Value]).ToList());
        sheets.Add((SheetName(summary.Title, sheets), summary));
        foreach (var t in doc.Tables) sheets.Add((SheetName(t.Title, sheets), t));

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            Add(zip, "[Content_Types].xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                + "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
                + "<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>"
                + string.Concat(sheets.Select((_, i) => $"<Override PartName=\"/xl/worksheets/sheet{i + 1}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"))
                + "</Types>");
            Add(zip, "_rels/.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
            Add(zip, "xl/workbook.xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>"
                + string.Concat(sheets.Select((s, i) => $"<sheet name=\"{X(s.Name)}\" sheetId=\"{i + 1}\" r:id=\"rId{i + 1}\"/>"))
                + "</sheets></workbook>");
            Add(zip, "xl/_rels/workbook.xml.rels",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + string.Concat(sheets.Select((_, i) => $"<Relationship Id=\"rId{i + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i + 1}.xml\"/>"))
                + $"<Relationship Id=\"rId{sheets.Count + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>");
            // Styles: 0 default, 1 bold header, 2 date-time.
            Add(zip, "xl/styles.xml",
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
                + "<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"yyyy-mm-dd hh:mm\"/></numFmts>"
                + "<fonts count=\"2\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font><font><b/><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>"
                + "<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills>"
                + "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>"
                + "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>"
                + "<cellXfs count=\"3\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/><xf numFmtId=\"0\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>"
                + "<xf numFmtId=\"164\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/></cellXfs>"
                + "<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>");
            for (var i = 0; i < sheets.Count; i++) Add(zip, $"xl/worksheets/sheet{i + 1}.xml", Sheet(sheets[i].Table));
        }
        return ms.ToArray();
    }

    private static string Sheet(ReportTable t)
    {
        var sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        sb.Append("<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>");
        sb.Append("<cols>");
        for (var c = 0; c < t.Columns.Count; c++)
        {
            var width = Math.Clamp(Math.Max(t.Columns[c].Length, t.Rows.Take(200).Select(r => c < r.Count ? Text(r[c]).Length : 0).DefaultIfEmpty(0).Max()) + 2, 8, 60);
            sb.Append(CultureInfo.InvariantCulture, $"<col min=\"{c + 1}\" max=\"{c + 1}\" width=\"{width}\" customWidth=\"1\"/>");
        }
        sb.Append("</cols><sheetData>");
        sb.Append("<row r=\"1\">");
        for (var c = 0; c < t.Columns.Count; c++) sb.Append(CultureInfo.InvariantCulture, $"<c r=\"{Col(c)}1\" t=\"inlineStr\" s=\"1\"><is><t>{X(t.Columns[c])}</t></is></c>");
        sb.Append("</row>");
        for (var r = 0; r < t.Rows.Count; r++)
        {
            var row = r + 2;
            sb.Append(CultureInfo.InvariantCulture, $"<row r=\"{row}\">");
            for (var c = 0; c < t.Rows[r].Count; c++) sb.Append(Cell($"{Col(c)}{row}", t.Rows[r][c]));
            sb.Append("</row>");
        }
        sb.Append("</sheetData></worksheet>");
        return sb.ToString();
    }

    private static string Cell(string reference, object? value) => value switch
    {
        null => "",
        int or long or double or float or decimal => string.Create(CultureInfo.InvariantCulture, $"<c r=\"{reference}\"><v>{value}</v></c>"),
        bool b => $"<c r=\"{reference}\" t=\"inlineStr\"><is><t>{(b ? "yes" : "no")}</t></is></c>",
        DateTimeOffset d => string.Create(CultureInfo.InvariantCulture, $"<c r=\"{reference}\" s=\"2\"><v>{d.LocalDateTime.ToOADate()}</v></c>"),
        DateTime d => string.Create(CultureInfo.InvariantCulture, $"<c r=\"{reference}\" s=\"2\"><v>{d.ToOADate()}</v></c>"),
        _ => $"<c r=\"{reference}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{X(Text(value))}</t></is></c>",
    };

    /// <summary>0 → A, 25 → Z, 26 → AA.</summary>
    public static string Col(int index)
    {
        var s = "";
        for (var n = index + 1; n > 0; n = (n - 1) / 26) s = (char)('A' + (n - 1) % 26) + s;
        return s;
    }

    /// <summary>Excel sheet names: max 31 characters, no []:*?/\ and unique.</summary>
    public static string SheetName(string title, IEnumerable<(string Name, ReportTable Table)> existing)
    {
        var clean = new string(title.Select(ch => "[]:*?/\\".Contains(ch) ? '-' : ch).ToArray()).Trim();
        if (clean.Length == 0) clean = "Sheet";
        if (clean.Length > 31) clean = clean[..31];
        var names = existing.Select(e => e.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var candidate = clean;
        for (var i = 2; names.Contains(candidate); i++) candidate = $"{clean[..Math.Min(clean.Length, 27)]} ({i})";
        return candidate;
    }

    public static string Text(object? v) => v switch
    {
        null => "",
        DateTimeOffset d => d.LocalDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
        bool b => b ? "yes" : "no",
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => v.ToString() ?? "",
    };

    /// <summary>XML-escapes and drops characters XML 1.0 cannot carry.</summary>
    private static string X(string s) => SecurityElement.Escape(new string(s.Where(ch => ch is '\t' or '\n' or '\r' || ch >= ' ').ToArray()))!;

    private static void Add(ZipArchive zip, string name, string content)
    {
        var e = zip.CreateEntry(name, CompressionLevel.Optimal);
        using var w = new StreamWriter(e.Open(), new UTF8Encoding(false));
        w.Write(content);
    }
}

/// <summary>Printable report (HTML, right-to-left when Arabic): open it and print to PDF, or read it in the email.</summary>
public static class HtmlReportWriter
{
    public static string Build(ReportDocument doc, bool arabic)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.Append($"<!DOCTYPE html><html lang=\"{(arabic ? "ar" : "en")}\" dir=\"{(arabic ? "rtl" : "ltr")}\"><head><meta charset=\"utf-8\"><title>{H(doc.Title)}</title><style>");
        sb.Append("body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;margin:24px;color:#1b1f24}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px;border-bottom:2px solid #1565c0;padding-bottom:4px}");
        sb.Append(".meta{color:#5f6b7a;font-size:12px;margin-bottom:16px}.kpis{display:flex;flex-wrap:wrap;gap:10px}.kpi{border:1px solid #d0d7de;border-radius:8px;padding:8px 12px;min-width:120px}");
        sb.Append(".kpi b{display:block;font-size:18px}.kpi span{font-size:12px;color:#5f6b7a}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:start;vertical-align:top}");
        sb.Append("th{background:#f0f3f6}tr:nth-child(even) td{background:#fafbfc}.note{font-size:12px;color:#5f6b7a}@media print{body{margin:8mm}h2{break-after:avoid}tr{break-inside:avoid}}");
        sb.Append("</style></head><body>");
        sb.Append($"<h1>{H(doc.Title)}</h1><div class=\"meta\">{H(doc.Server)} — {H(doc.At.LocalDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))}</div>");
        sb.Append("<div class=\"kpis\">");
        foreach (var kv in doc.Summary) sb.Append($"<div class=\"kpi\"><b>{H(kv.Value)}</b><span>{H(kv.Key)}</span></div>");
        sb.Append("</div>");
        foreach (var t in doc.Tables)
        {
            sb.Append($"<h2>{H(t.Title)}</h2>");
            if (t.Note is not null) sb.Append($"<p class=\"note\">{H(t.Note)}</p>");
            if (t.Rows.Count == 0) { sb.Append($"<p class=\"note\">{(arabic ? "لا يوجد" : "None")}</p>"); continue; }
            sb.Append("<table><thead><tr>");
            foreach (var c in t.Columns) sb.Append($"<th>{H(c)}</th>");
            sb.Append("</tr></thead><tbody>");
            foreach (var r in t.Rows.Take(2000))
            {
                sb.Append("<tr>");
                foreach (var v in r) sb.Append($"<td>{H(XlsxWriter.Text(v))}</td>");
                sb.Append("</tr>");
            }
            sb.Append("</tbody></table>");
            if (t.Rows.Count > 2000) sb.Append($"<p class=\"note\">+{t.Rows.Count - 2000} (Excel)</p>");
        }
        sb.Append("</body></html>");
        return sb.ToString();
    }
}
