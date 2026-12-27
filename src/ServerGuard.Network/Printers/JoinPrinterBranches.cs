using ServerGuard.Infrastructure.Join;

namespace ServerGuard.Network.Printers;

/// <summary>Branches for printers, read from the branch list of device joining.</summary>
public sealed class JoinPrinterBranches(JoinService join) : IPrinterBranches
{
    public IReadOnlyList<PrinterBranchInfo> Branches() =>
        [.. join.Branches().Select(b => new PrinterBranchInfo(b.Id, b.Name, b.Prefix, b.OuDn))];

    public IReadOnlyList<string> Machines(Guid branchId) =>
        join.Health().FirstOrDefault(h => h.BranchId == branchId)?.Machines ?? [];
}
