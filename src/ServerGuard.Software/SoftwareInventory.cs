using ServerGuard.Core.Agents;
using ServerGuard.Infrastructure.Agents;
using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Software;

/// <summary>One program across the network: on how many computers, which versions.</summary>
public sealed record InventoryRow(string Name, string? Publisher, int Computers, IReadOnlyList<string> Versions, IReadOnlyList<string> Machines);

/// <summary>Licences the company owns for a product (matched by name), to compare with what is installed.</summary>
public sealed class Licence
{
    public Guid Id { get; set; } = Guid.NewGuid();
    /// <summary>Text contained in the program name, e.g. "AutoCAD" or "Microsoft 365".</summary>
    public string Product { get; set; } = "";
    public int Owned { get; set; }
    public string? Note { get; set; }
}

public sealed record NewLicence(string Product, int Owned, string? Note);

public sealed record LicenceRow(Licence Licence, int Installed, IReadOnlyList<string> Machines, bool OverLimit);

/// <summary>What is installed on the computers that run the agent (from their software inventory), and licence counts.</summary>
public sealed class SoftwareInventory(AgentRegistry agents)
{
    private readonly string _file = JsonFile.PathOf("software", "licences.json");
    private readonly Lock _gate = new();

    private IEnumerable<(string Machine, IReadOnlyList<SoftwareItem> Items)> Data() =>
        agents.List().Select(a => (a.MachineName, (IReadOnlyList<SoftwareItem>)(agents.Get(a.Id)?.Software ?? [])));

    public IReadOnlyList<InventoryRow> Inventory() => Aggregate(Data());

    public IReadOnlyList<Licence> Licences() => JsonFile.Load<List<Licence>>(_file) ?? [];

    public IReadOnlyList<LicenceRow> LicenceReport() => Check(Licences(), Data());

    public static IReadOnlyList<InventoryRow> Aggregate(IEnumerable<(string Machine, IReadOnlyList<SoftwareItem> Items)> data) =>
        data.SelectMany(d => d.Items.Where(i => !string.IsNullOrWhiteSpace(i.Name)).Select(i => (d.Machine, Item: i)))
            .GroupBy(x => x.Item.Name.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var machines = g.Select(x => x.Machine).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
                return new InventoryRow(g.First().Item.Name.Trim(), g.Select(x => x.Item.Publisher).FirstOrDefault(p => !string.IsNullOrWhiteSpace(p)),
                    machines.Count, g.Select(x => x.Item.Version).OfType<string>().Distinct().Order().ToList(), machines);
            })
            .OrderByDescending(r => r.Computers).ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    /// <summary>A computer counts once per licence, however many matching programs (e.g. several Office apps) it has.</summary>
    public static IReadOnlyList<LicenceRow> Check(IEnumerable<Licence> licences, IEnumerable<(string Machine, IReadOnlyList<SoftwareItem> Items)> data)
    {
        var list = data.ToList();
        return licences.Select(l =>
        {
            var machines = list.Where(d => d.Items.Any(i => i.Name.Contains(l.Product, StringComparison.OrdinalIgnoreCase)))
                .Select(d => d.Machine).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            return new LicenceRow(l, machines.Count, machines, machines.Count > l.Owned);
        }).OrderByDescending(r => r.OverLimit).ThenBy(r => r.Licence.Product, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public Licence AddLicence(NewLicence req)
    {
        var product = (req.Product ?? "").Trim();
        if (product.Length is < 2 or > 100) throw new ArgumentException("Enter the product name as it appears in Apps & features (2-100 characters).");
        if (req.Owned is < 0 or > 100_000) throw new ArgumentException("Owned licences must be 0 to 100000.");
        var l = new Licence { Product = product, Owned = req.Owned, Note = string.IsNullOrWhiteSpace(req.Note) ? null : req.Note.Trim()[..Math.Min(200, req.Note.Trim().Length)] };
        lock (_gate)
        {
            var list = Licences().ToList();
            var existing = list.FindIndex(x => x.Product.Equals(product, StringComparison.OrdinalIgnoreCase));
            if (existing >= 0) { l.Id = list[existing].Id; list[existing] = l; } else list.Add(l);
            JsonFile.Save(_file, list);
        }
        return l;
    }

    public bool RemoveLicence(Guid id)
    {
        lock (_gate)
        {
            var list = Licences().ToList();
            if (list.RemoveAll(l => l.Id == id) == 0) return false;
            JsonFile.Save(_file, list);
            return true;
        }
    }
}
