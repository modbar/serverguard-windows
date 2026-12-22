using ServerGuard.Infrastructure.Storage;

namespace ServerGuard.Infrastructure.Join;

/// <summary>
/// A ZeroTier Central account (my.zerotier.com) and its API token. Several can be used side by side, e.g. one free
/// account per group of branches; each "central" network points at the account that manages it.
/// </summary>
public sealed class ZeroTierAccount
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    /// <summary>The API access token, protected with the machine key like every other secret. Never sent to the web app.</summary>
    public string? ProtectedToken { get; set; }
}

public sealed record ZeroTierAccountView(Guid Id, string Name, bool HasToken, int Networks);

/// <param name="Token">Empty keeps the saved token.</param>
public sealed record ZeroTierAccountUpdate(string? Name, string? Token);

/// <summary>A network found in an account; <paramref name="AddedAs"/> is the ServerGuard network that already uses it.</summary>
public sealed record ZtDiscoveredNetwork(string NetworkId, string? Name, int Members, Guid? AddedAs);

public sealed partial class JoinService
{
    /// <summary>All ZeroTier Central accounts (after moving the per-network tokens of 1.17 into accounts).</summary>
    public IReadOnlyList<ZeroTierAccount> ZeroTierAccounts()
    {
        ZeroTierNetworks(); // runs the migration when needed
        return JsonFile.Load<List<ZeroTierAccount>>(_ztAccountsFile) ?? [];
    }

    public IReadOnlyList<ZeroTierAccountView> ZeroTierAccountViews()
    {
        var nets = ZeroTierNetworks();
        return ZeroTierAccounts().Select(a => View(a, nets)).ToList();
    }

    private static ZeroTierAccountView View(ZeroTierAccount a, IReadOnlyList<ZeroTierNetwork> nets) =>
        new(a.Id, a.Name, !string.IsNullOrEmpty(a.ProtectedToken), nets.Count(n => n.Mode == "central" && n.AccountId == a.Id));

    public async Task<ZeroTierAccountView> SaveZeroTierAccountAsync(Guid? id, ZeroTierAccountUpdate u, CancellationToken ct)
    {
        var token = u.Token?.Trim();
        await ZtGate.WaitAsync(ct);
        try
        {
            var nets = ZeroTierNetworks();
            var list = ZeroTierAccounts().ToList();
            var a = id is { } x ? list.FirstOrDefault(m => m.Id == x) ?? throw new KeyNotFoundException("ZeroTier account not found.") : new ZeroTierAccount();
            if (string.IsNullOrEmpty(token))
            {
                if (string.IsNullOrEmpty(a.ProtectedToken)) throw new ArgumentException("Enter the account's API access token (my.zerotier.com > Account > API Access Tokens).");
            }
            else
            {
                if (list.FirstOrDefault(m => m.Id != a.Id && secrets.Unprotect(m.ProtectedToken) == token) is { } same)
                    throw new ArgumentException($"This token is already saved as the account \"{same.Name}\".");
                a.ProtectedToken = secrets.Protect(token);
            }
            var name = (u.Name ?? "").Trim();
            a.Name = name.Length == 0 ? $"ZeroTier account {list.Count + (id is null ? 1 : 0)}" : name.Length > 64 ? name[..64] : name;
            if (id is null) list.Add(a);
            JsonFile.Save(_ztAccountsFile, list);
            return View(a, nets);
        }
        finally { ZtGate.Release(); }
    }

    /// <summary>False when not found; refused while a network uses the account.</summary>
    public async Task<bool> DeleteZeroTierAccountAsync(Guid id, CancellationToken ct)
    {
        await ZtGate.WaitAsync(ct);
        try
        {
            var list = ZeroTierAccounts().ToList();
            if (list.FirstOrDefault(a => a.Id == id) is not { } account) return false;
            var used = ZeroTierNetworks().Where(n => n.Mode == "central" && n.AccountId == id).Select(n => n.Name).ToList();
            if (used.Count > 0)
                throw new InvalidOperationException($"The account {account.Name} still manages {string.Join(", ", used)}: move or delete those networks first.");
            list.Remove(account);
            JsonFile.Save(_ztAccountsFile, list);
            return true;
        }
        finally { ZtGate.Release(); }
    }

    /// <summary>The networks the account's token can see, marked with the ServerGuard network that already uses each one.</summary>
    public async Task<IReadOnlyList<ZtDiscoveredNetwork>> DiscoverZeroTierAsync(Guid accountId, CancellationToken ct)
    {
        var account = ZeroTierAccounts().FirstOrDefault(a => a.Id == accountId) ?? throw new KeyNotFoundException("ZeroTier account not found.");
        var token = secrets.Unprotect(account.ProtectedToken) ?? throw new InvalidOperationException($"The API token of {account.Name} is missing.");
        var added = ZeroTierNetworks().ToDictionary(n => n.NetworkId, n => n.Id);
        var found = await Central(token).ListNetworksAsync(ct);
        return found
            .Select(n => new ZtDiscoveredNetwork(n.Id, n.Name, n.Members, added.TryGetValue(n.Id, out var g) ? g : null))
            .OrderBy(n => n.Name ?? n.NetworkId, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private ZeroTierCentral Central(string token) => centralFactory?.Invoke(token) ?? new ZeroTierCentral(token);

    /// <summary>The API token a network's controller is called with: its account's for Central, its own for self-hosted.</summary>
    private string? Token(ZeroTierNetwork n) =>
        n.Mode == "central" && n.AccountId is { } id
            ? secrets.Unprotect((JsonFile.Load<List<ZeroTierAccount>>(_ztAccountsFile) ?? []).FirstOrDefault(a => a.Id == id)?.ProtectedToken)
            : secrets.Unprotect(n.ProtectedToken);

    private bool HasToken(ZeroTierNetwork n) =>
        n.Mode == "central" && n.AccountId is { } id
            ? (JsonFile.Load<List<ZeroTierAccount>>(_ztAccountsFile) ?? []).Any(a => a.Id == id && !string.IsNullOrEmpty(a.ProtectedToken))
            : !string.IsNullOrEmpty(n.ProtectedToken);

    /// <summary>
    /// The account of a central network being saved: the chosen one; else the one whose token is <paramref name="token"/>
    /// (a new account named after the network when none has it); else the account it already had.
    /// </summary>
    private Guid? AccountFor(List<ZeroTierAccount> accounts, Guid? chosen, string? token, Guid? current, string networkName)
    {
        if (chosen is { } c)
            return accounts.Any(a => a.Id == c) ? c : throw new ArgumentException("Unknown ZeroTier account (it may have been deleted): refresh the page.");
        token = token?.Trim();
        if (string.IsNullOrEmpty(token)) return current is { } k && accounts.Any(a => a.Id == k) ? k : null;
        if (accounts.FirstOrDefault(a => secrets.Unprotect(a.ProtectedToken) == token) is { } same) return same.Id;
        var created = new ZeroTierAccount { Name = networkName, ProtectedToken = secrets.Protect(token) };
        accounts.Add(created);
        return created.Id;
    }

    /// <summary>
    /// 1.17 kept a token on each central network. On first read each distinct token becomes an account (named after its
    /// first network) and the networks point at it, so a token shared by several networks is now one account.
    /// </summary>
    private List<ZeroTierNetwork> MigrateTokensToAccounts(List<ZeroTierNetwork> networks)
    {
        if (File.Exists(_ztAccountsFile)) return networks;
        var accounts = new List<ZeroTierAccount>();
        var byToken = new Dictionary<string, ZeroTierAccount>(StringComparer.Ordinal);
        foreach (var n in networks.Where(n => n.Mode == "central" && !string.IsNullOrEmpty(n.ProtectedToken)))
        {
            if (secrets.Unprotect(n.ProtectedToken) is not { Length: > 0 } token) continue; // unreadable on this machine: leave it
            if (!byToken.TryGetValue(token, out var account))
            {
                account = new ZeroTierAccount { Name = n.Name, ProtectedToken = n.ProtectedToken };
                byToken[token] = account;
                accounts.Add(account);
            }
            n.AccountId = account.Id;
            n.ProtectedToken = null;
        }
        JsonFile.Save(_ztAccountsFile, accounts); // written first: a crash before the next line leaves tokens in both, not lost
        JsonFile.Save(_ztNetworksFile, networks);
        return networks;
    }
}
