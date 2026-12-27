using ServerGuard.Core.Execution;

namespace ServerGuard.Network.Printers;

public sealed record PrinterDriverInfo(string Name, string? Manufacturer);

public sealed record CreatePrinterRequest(Guid? BranchId, string Name, string Host, string Driver, string? InfPath, string? ShareName, string? Location, string? Comment);

/// <summary>
/// Creates network printers on this machine's print server: driver, standard TCP/IP port, shared printer with
/// Branch Office Direct Printing (PCs send the job straight to the printer's IP, not through the server).
/// </summary>
public sealed class PrintServerAdmin(IPowerShellExecutor ps)
{
    private const string Module = "PrintManagement";

    private static PsCommand Cmd(string name) => PsCommand.Of(name).FromModule(Module);

    public async Task<IReadOnlyList<PrinterDriverInfo>> DriversAsync(CancellationToken ct)
    {
        var r = await ps.InvokeAsync(Cmd("Get-PrinterDriver"), ct);
        r.EnsureSuccess();
        return [.. r.Objects.Select(o => new PrinterDriverInfo(o.Req("Name"), o.Str("Manufacturer")))
            .DistinctBy(d => d.Name, StringComparer.OrdinalIgnoreCase).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Returns the share name. Every value is validated before the first command runs.</summary>
    public async Task<string> CreateAsync(CreatePrinterRequest r, string? branchPrefix, string? branchName, CancellationToken ct)
    {
        var name = PrinterRules.ShareName(r.Name);
        var share = string.IsNullOrWhiteSpace(r.ShareName) ? name : PrinterRules.ShareName(r.ShareName);
        var host = PrinterRules.Host(r.Host);
        var driver = r.Driver?.Trim() is { Length: > 0 and <= 200 } d && !d.Any(char.IsControl) ? d : throw new ArgumentException("Choose a driver.");
        var inf = string.IsNullOrWhiteSpace(r.InfPath) ? null : PrinterRules.InfPath(r.InfPath);
        var location = Text(r.Location, "Location") ?? branchName;
        var comment = Text(r.Comment, "Comment");
        var port = PrinterRules.PortName(branchPrefix, host);

        if (inf is not null)
            (await ps.InvokeAsync(Cmd("Add-PrinterDriver").With("Name", driver).With("InfPath", inf).WithTimeout(TimeSpan.FromMinutes(5)), ct)).EnsureSuccess();
        else if (!(await DriversAsync(ct)).Any(x => x.Name.Equals(driver, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Driver \"{driver}\" is not installed on the print server. Give the path of its .inf file.");

        var existing = await ps.InvokeAsync(Cmd("Get-PrinterPort").With("Name", port), ct);
        var current = existing.Success ? existing.Objects.FirstOrDefault() : null;
        if (current is null)
            (await ps.InvokeAsync(Cmd("Add-PrinterPort").With("Name", port).With("PrinterHostAddress", host), ct)).EnsureSuccess();
        else if (!string.Equals(current.Str("PrinterHostAddress"), host, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"Port {port} already exists for another address ({current.Str("PrinterHostAddress")}).");

        (await ps.InvokeAsync(Cmd("Add-Printer").With("Name", name).With("DriverName", driver).With("PortName", port).Switch("Shared").With("ShareName", share)
            .WithIf(location is not null, "Location", location).WithIf(comment is not null, "Comment", comment), ct)).EnsureSuccess();
        (await ps.InvokeAsync(Cmd("Set-Printer").With("Name", name).With("RenderingMode", "BranchOffice"), ct)).EnsureSuccess();
        return share;
    }

    /// <summary>
    /// Removes the printer shared as <paramref name="share"/> (its printer name can differ from the share name), but only
    /// when it is still there on a ServerGuard port (SG_...). Returns false when it is gone or no longer ServerGuard's,
    /// so a printer made by hand under the same name is never deleted.
    /// </summary>
    public async Task<bool> DeleteAsync(string share, CancellationToken ct)
    {
        share = PrinterRules.ShareName(share);
        var list = await ps.InvokeAsync(Cmd("Get-Printer"), ct);
        list.EnsureSuccess();
        var printer = list.Objects.FirstOrDefault(o => string.Equals(o.Str("ShareName"), share, StringComparison.OrdinalIgnoreCase));
        if (printer?.Str("Name") is not { } name || printer.Str("PortName")?.StartsWith("SG_", StringComparison.OrdinalIgnoreCase) != true) return false;
        (await ps.InvokeAsync(Cmd("Remove-Printer").With("Name", name), ct)).EnsureSuccess();
        return true;
    }

    private static string? Text(string? value, string what)
    {
        var v = value?.Trim();
        if (string.IsNullOrEmpty(v)) return null;
        if (v.Length > 200 || v.Any(char.IsControl)) throw new ArgumentException($"{what} is too long or has control characters.");
        return v;
    }
}
