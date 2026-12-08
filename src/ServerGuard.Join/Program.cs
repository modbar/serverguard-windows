using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using ServerGuard.Core.Join;
using ServerGuard.Join;

[assembly: SupportedOSPlatform("windows")]

namespace ServerGuard.Join
{
    public static class Program
    {
        private static bool _relaunched;

        public static string Version { get; } = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

        public static async Task<int> Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            Console.WriteLine($"ServerGuard Domain Join {Version}");
            Console.WriteLine();
            int code;
            try { code = await RunAsync(args); }
            catch (JoinFailedException ex) { Log.Error(ex.Message); code = 1; }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException)
            {
                Log.Error($"{ex.GetType().Name}: {ex.Message}");
                code = 1;
            }
            if (Sys.OwnsConsole() && !args.Contains("--quiet") && !_relaunched)
            {
                Console.WriteLine();
                Console.Write("Press Enter to close...");
                Console.ReadLine();
            }
            return code;
        }

        private static string? Arg(string[] a, string name)
        {
            var i = Array.FindIndex(a, x => x.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < a.Length ? a[i + 1] : null;
        }

        private static string Ask(string prompt)
        {
            Console.Write(prompt);
            return (Console.ReadLine() ?? "").Trim();
        }

        private static async Task<int> RunAsync(string[] args)
        {
            if (args.Any(a => a is "help" or "--help" or "-h" or "/?"))
            {
                Console.WriteLine("""
                    Joins this PC to the domain managed by ServerGuard (no domain password needed on the PC).

                      ServerGuard.Join.exe --server https://SERVER:8443 --key BRANCH-KEY [--thumbprint CERT]
                                           [--zerotier NETWORK-ID [--zerotier-msi "ZeroTier One.msi"]]
                                           [--no-agent] [--no-reboot] [--quiet]

                    The exact command for each branch is on the ServerGuard "Join devices" page.
                    Branch PCs: --zerotier installs ZeroTier One, joins the network and waits for approval in ServerGuard.
                    """);
                return 0;
            }
            if (!Sys.IsAdmin())
            {
                // Double-click / normal prompt: ask for elevation (UAC) and run the same command elevated in a new window.
                Log.Info("Administrator rights are needed; asking Windows for permission...");
                var psi = new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!)
                {
                    UseShellExecute = true, Verb = "runas",
                    Arguments = string.Join(' ', args.Select(a => a.Length > 0 && !a.Any(c => c is ' ' or '"') ? a : "\"" + a.Replace("\"", "") + "\"")),
                };
                try
                {
                    using var p = System.Diagnostics.Process.Start(psi);
                    if (p is null) throw new JoinFailedException("Could not start the elevated process.");
                    _relaunched = true; // the elevated window shows the output and waits for Enter itself
                    await p.WaitForExitAsync();
                    return p.ExitCode;
                }
                catch (System.ComponentModel.Win32Exception) { throw new JoinFailedException("Administrator permission was refused. Run as Administrator."); }
            }

            if (Arg(args, "--server") is null)
            {
                // Started by double-click: the administrator pastes the command from the "How to join" page.
                Console.WriteLine("Paste the command from ServerGuard (Join devices > How to join), or type the server address.");
                args = [.. args, .. PastedCommand.Parse(Ask("> "))];
                if (Arg(args, "--server") is null) throw new JoinFailedException("No server address found. It must start with https:// (e.g. https://10.147.17.111:8443).");
                if (Arg(args, "--key") is null) args = [.. args, "--key", Ask("Branch join key: ")];
                if (Arg(args, "--zerotier") is null)
                {
                    var nwid = Ask("ZeroTier network ID (branch PCs; leave empty on the head-office network): ");
                    if (nwid.Length > 0) args = [.. args, "--zerotier", nwid];
                }
                Console.WriteLine();
            }
            var server = Arg(args, "--server")!;
            var key = Arg(args, "--key") ?? "";
            var thumbprint = Arg(args, "--thumbprint");
            var networkId = Arg(args, "--zerotier")?.Trim().ToLowerInvariant();
            if (!Uri.TryCreate(server, UriKind.Absolute, out var serverUri) || serverUri.Scheme != "https")
                throw new JoinFailedException($"The server address must start with https:// (got \"{server}\").");
            if (string.IsNullOrWhiteSpace(key)) throw new JoinFailedException("The branch join key is required.");
            if (networkId is not null && !ZeroTierIds.IsNetworkId(networkId)) throw new JoinFailedException("The ZeroTier network ID must be 16 hex characters.");
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
            var ct = cts.Token;

            // ---- 1. this PC
            Log.Step("Checking this PC");
            var joined = Sys.JoinedDomain();
            if (joined is not null)
            {
                // Already joined: on a branch PC, re-running the tool repairs DNS over ZeroTier (fixes "domain isn't available").
                if (networkId is null || !IPAddress.TryParse(serverUri.Host, out _))
                    throw new JoinFailedException($"This PC is already a member of the domain {joined}.");
                return await RepairBranchDnsAsync(joined, networkId, serverUri.Host, ct);
            }
            var edition = Sys.Edition;
            if (edition.Contains("Core", StringComparison.OrdinalIgnoreCase) || edition.StartsWith("Home", StringComparison.OrdinalIgnoreCase))
                throw new JoinFailedException($"{Sys.ProductName} cannot join a domain. Upgrade to Windows Pro or Enterprise.");
            Log.Ok($"{Environment.MachineName} - {Sys.ProductName} ({edition})");

            // ---- 2. ZeroTier (branch PCs)
            string? nodeId = null, ztAddress = null;
            if (networkId is not null)
            {
                Log.Step("ZeroTier");
                if (!ZeroTier.Installed)
                {
                    Log.Info("Installing ZeroTier One...");
                    await ZeroTier.InstallAsync(Arg(args, "--zerotier-msi"), ct);
                }
                Log.Ok("ZeroTier One is installed");
                nodeId = await ZeroTier.NodeIdAsync(ct);
                await ZeroTier.JoinAsync(networkId, ct);
                var (status, address) = await ZeroTier.NetworkAsync(networkId, ct);
                if (status != "OK" || address is null)
                {
                    Console.WriteLine();
                    Log.Warn($"Waiting for approval of device  {nodeId}");
                    Log.Info("Approve it in ServerGuard (Join devices > ZeroTier) or on my.zerotier.com (your network > Members > tick Auth).");
                    Console.WriteLine();
                    var since = DateTime.UtcNow;
                    while ((status != "OK" || address is null) && DateTime.UtcNow - since < TimeSpan.FromMinutes(60))
                    {
                        await Task.Delay(5000, ct);
                        (status, address) = await ZeroTier.NetworkAsync(networkId, ct);
                        Console.Write($"\r    status: {status ?? "joining",-20}");
                    }
                    Console.WriteLine();
                    if (status != "OK" || address is null) throw new JoinFailedException($"Not approved on ZeroTier within 60 minutes (status {status}). Run the tool again after approving {nodeId}.");
                }
                ztAddress = address;
                Log.Ok($"Connected to the ZeroTier network as {address} (device {nodeId})");
            }

            // ---- 3. ask ServerGuard for the computer account (offline domain join)
            Log.Step($"Contacting {serverUri.Authority}");
            using var api = new ServerApi(server, thumbprint);
            var req = new JoinRequest(key.Trim(), Environment.MachineName, Sys.ProductName, edition, await Sys.SerialAsync(), Sys.Macs(), nodeId, Version, networkId);
            JoinResponse? res = null;
            for (var attempt = 1; res is null; attempt++)
            {
                try { res = await api.RequestAsync(req, ct); }
                catch (HttpRequestException ex) when (attempt < 12)
                {
                    // Right after ZeroTier approval the route can take a few seconds.
                    Log.Info($"Server not reachable yet ({ex.Message}); retrying...");
                    await Task.Delay(5000, ct);
                }
                catch (HttpRequestException ex)
                {
                    throw new JoinFailedException(
                        $"Cannot reach ServerGuard at {serverUri.Authority}: {ex.Message}{Environment.NewLine}" +
                        $"    Check: 1) the port is the ServerGuard port (default 8443), copy the command again from the Join devices page;{Environment.NewLine}" +
                        $"           2) on the server, Join devices > ZeroTier: the ZeroTier network must be Private (Public blocks ServerGuard);{Environment.NewLine}" +
                        $"           3) from this PC: Test-NetConnection {serverUri.Host} -Port {serverUri.Port}");
                }
            }
            Log.Ok($"This PC will be {res.ComputerName} in {res.Domain}{(res.Ou is null ? "" : $" ({res.Ou})")}");

            // ---- 4. DNS: the PC must find the domain controllers
            Log.Step("DNS");
            await EnsureDnsAsync(res, ztAddress, networkId, ct);
            // Do not join a PC that cannot find a domain controller: nobody could sign in to it afterwards.
            await VerifyDcLocatorAsync(res, ct);

            // ---- 5. apply the offline domain join
            Log.Step("Joining the domain");
            var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", $"sg-{Guid.NewGuid():N}.odj");
            try
            {
                await File.WriteAllBytesAsync(file, Convert.FromBase64String(res.Blob), ct);
                var r = await Sys.RunAsync(Path.Combine(Environment.SystemDirectory, "djoin.exe"),
                    ["/requestODJ", "/loadfile", file, "/windowspath", Environment.GetFolderPath(Environment.SpecialFolder.Windows), "/localos"], ct: ct);
                if (r.ExitCode != 0)
                {
                    await TryComplete(api, key, res, false, $"djoin /requestODJ failed: {r.Output}", ct);
                    throw new JoinFailedException($"djoin failed ({r.ExitCode}): {r.Output}");
                }
            }
            finally { try { File.Delete(file); } catch (IOException) { } }
            Log.Ok($"Joined. The PC becomes {res.ComputerName} after the restart.");

            // ---- 6. ServerGuard agent
            string? agentNote = null;
            if (!args.Contains("--no-agent") && res.AgentKey is not null)
            {
                Log.Step("Installing the ServerGuard agent");
                try
                {
                    var exe = Path.Combine(Path.GetTempPath(), $"ServerGuard.Agent-{Guid.NewGuid():N}.exe");
                    await api.DownloadAsync("agent/ServerGuard.Agent.exe", exe, ct);
                    var sig = await Sys.PowerShellAsync(AgentSignature.Script,
                        new Dictionary<string, string> { ["SG_SELF"] = Environment.ProcessPath ?? "", ["SG_FILE"] = exe }, ct);
                    var (signedOk, signNote) = AgentSignature.Check(sig.Output);
                    if (!signedOk)
                    {
                        try { File.Delete(exe); } catch (IOException) { }
                        throw new IOException("not installing the agent: " + signNote);
                    }
                    Log.Info("Agent signature: " + signNote);
                    var agentArgs = new List<string> { "install", "--server", res.AgentServer ?? server, "--key", res.AgentKey };
                    if (res.AgentThumbprint is { Length: > 0 } t) agentArgs.AddRange(["--thumbprint", t]);
                    var r = await Sys.RunAsync(exe, agentArgs, ct: ct);
                    try { File.Delete(exe); } catch (IOException) { }
                    if (r.ExitCode == 0) Log.Ok("Agent installed");
                    else { agentNote = $"agent install failed: {r.Output}"; Log.Warn(agentNote); }
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException)
                {
                    agentNote = $"agent install failed: {ex.Message}";
                    Log.Warn(agentNote);
                }
            }

            await TryComplete(api, key, res, true, $"Joined as {res.ComputerName}{(agentNote is null ? "" : "; " + agentNote)}", ct);

            // ---- 7. restart
            if (args.Contains("--no-reboot"))
            {
                Log.Warn("Restart this PC to finish joining the domain.");
            }
            else
            {
                Log.Step("Restarting in 60 seconds (cancel with: shutdown /a)");
                await Sys.RunAsync("shutdown.exe", ["/r", "/t", "60", "/c", $"ServerGuard: joining the domain as {res.ComputerName}"], ct: ct);
            }
            return 0;
        }

        private static async Task TryComplete(ServerApi api, string key, JoinResponse res, bool success, string message, CancellationToken ct)
        {
            try { await api.CompleteAsync(new JoinCompletion(key.Trim(), res.RequestId, success, message), ct); }
            catch (Exception ex) when (ex is HttpRequestException or JoinFailedException) { Log.Warn($"Could not report the result to ServerGuard: {ex.Message}"); }
        }

        /// <summary>
        /// Makes sure the domain name resolves to a domain controller. If it does not (branch PC, DHCP DNS from the ISP router),
        /// a Name Resolution Policy rule sends ONLY the domain's names to the domain controllers; internet DNS is unchanged.
        /// </summary>
        /// <summary>
        /// Makes sure the domain name resolves to a domain controller.
        /// Branch PC (ZeroTier): the ZeroTier adapter gets the DC as its DNS server and becomes the preferred adapter, so every
        /// lookup goes to the DC first (it also resolves internet names). A rule for the domain only is not enough there: when
        /// the domain is a subdomain of a public one, the router's DNS answers "does not exist" for it.
        /// Office PC: if DHCP does not hand out the DC as DNS, a Name Resolution Policy rule sends only the domain's names to it.
        /// </summary>
        private static async Task EnsureDnsAsync(JoinResponse res, string? ztAddress, string? networkId, CancellationToken ct)
        {
            if (res.DnsServers.Count == 0) throw new JoinFailedException($"The server sent no DNS servers for {res.Domain}.");
            var env = new Dictionary<string, string> { ["SG_DOMAIN"] = res.Domain, ["SG_DNS"] = string.Join(',', res.DnsServers), ["SG_IP"] = ztAddress ?? "" };
            if (ztAddress is not null)
            {
                if (networkId is not null) await ZeroTier.DisallowManagedDnsAsync(networkId, ct);
                Log.Info($"DNS: domain controller {string.Join(", ", res.DnsServers)} first on the ZeroTier and network adapters (router DNS kept as backup)");
                // Windows asks every adapter's DNS in parallel and takes the first answer, so the router's "does not exist"
                // (the domain is a subdomain of the company's internet domain) wins unless EVERY active adapter asks the DC first.
                var r = await Sys.PowerShellAsync("""
                    $ErrorActionPreference = 'Stop'
                    $dns = @($env:SG_DNS -split ',')
                    $zt = (Get-NetIPAddress -IPAddress $env:SG_IP).InterfaceIndex | Select-Object -First 1
                    Set-DnsClientServerAddress -InterfaceIndex $zt -ServerAddresses $dns
                    Set-DnsClient -InterfaceIndex $zt -ConnectionSpecificSuffix $env:SG_DOMAIN -RegisterThisConnectionsAddress $true
                    Set-NetIPInterface -InterfaceIndex $zt -AutomaticMetric Enabled
                    foreach ($nic in @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $zt })) {
                        $current = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).ServerAddresses | Where-Object { $_ -and $_ -notin $dns })
                        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses ($dns + $current)
                    }
                    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'ServerGuard' } | Remove-DnsClientNrptRule -Force
                    Clear-DnsClientCache
                    'ok'
                    """, env, ct);
                if (r.ExitCode != 0) throw new JoinFailedException($"Could not set DNS on the ZeroTier adapter: {r.Output}");
            }
            else if (!await ResolvesToDc(res))
            {
                // Office or VPN branch whose DHCP does not hand out the DC as DNS: same proven fix as on ZeroTier PCs — the DC first on
                // every active network adapter, the current DNS kept as backup (a domain-only NRPT rule is not reliable when the
                // router's DNS answers "does not exist" for the domain, e.g. a subdomain of the company's internet domain).
                Log.Info($"{res.Domain} is not found through this network's DNS; putting the domain controller {string.Join(", ", res.DnsServers)} first");
                var r = await Sys.PowerShellAsync("""
                    $ErrorActionPreference = 'Stop'
                    $dns = @($env:SG_DNS -split ',')
                    foreach ($nic in @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })) {
                        $current = @((Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4).ServerAddresses | Where-Object { $_ -and $_ -notin $dns })
                        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses ($dns + $current)
                    }
                    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'ServerGuard' } | Remove-DnsClientNrptRule -Force
                    Clear-DnsClientCache
                    'ok'
                    """, env, ct);
                if (r.ExitCode != 0) throw new JoinFailedException($"Could not configure DNS for {res.Domain}: {r.Output}");
                Log.Warn("Better: set the branch DHCP (e.g. Sophos > DHCP) to hand out the domain controller as DNS server, so no PC needs this.");
            }
            var found = false;
            for (var i = 0; i < 10 && !(found = await ResolvesToDc(res)); i++) await Task.Delay(2000, ct);
            if (found) Log.Ok($"DNS finds the domain controllers of {res.Domain}");
            else Log.Warn($"DNS does not find the domain controller records of {res.Domain} yet. Check from this PC: " +
                $"Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.{res.Domain} -Server {res.DnsServers[0]}");
        }

        private static async Task<int> RepairBranchDnsAsync(string netbios, string networkId, string dcAddress, CancellationToken ct)
        {
            var domain = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
            if (string.IsNullOrEmpty(domain)) throw new JoinFailedException($"This PC is a member of {netbios}, but its DNS domain name is unknown.");
            Log.Ok($"{Environment.MachineName} is already a member of {domain}; repairing DNS over ZeroTier");
            if (!ZeroTier.Installed) throw new JoinFailedException("ZeroTier One is not installed on this PC.");
            var (status, address) = await ZeroTier.NetworkAsync(networkId, ct);
            if (status != "OK" || address is null) throw new JoinFailedException($"This PC is not connected to the ZeroTier network {networkId} (status {status}).");
            var fake = new JoinResponse(Guid.Empty, Environment.MachineName, domain, null, "", [dcAddress], null, null, null);
            Log.Step("DNS");
            await EnsureDnsAsync(fake, address, networkId, ct);
            await VerifyDcLocatorAsync(fake, ct);
            Log.Ok($"Done. Sign out and sign in with {netbios}\\username.");
            return 0;
        }

        /// <summary>The same lookup Windows does at sign-in (DC locator: DNS SRV records + LDAP ping).</summary>
        private static async Task VerifyDcLocatorAsync(JoinResponse res, CancellationToken ct)
        {
            ProcessResult r = new(1, "");
            for (var attempt = 0; attempt < 6; attempt++)
            {
                r = await Sys.RunAsync(Path.Combine(Environment.SystemDirectory, "nltest.exe"), [$"/dsgetdc:{res.Domain}", "/force"], ct: ct);
                if (r.ExitCode == 0) break;
                await Task.Delay(5000, ct);
            }
            var lines = r.Output.Split('\n').Select(l => l.Trim()).ToList();
            if (r.ExitCode != 0)
                throw new JoinFailedException(
                    $"This PC cannot find a domain controller of {res.Domain} (nltest: {lines.FirstOrDefault()}). Not joining, so the PC stays usable.{Environment.NewLine}" +
                    $"    Check from this PC (as administrator):{Environment.NewLine}" +
                    $"      Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.{res.Domain} -Server {res.DnsServers.FirstOrDefault()}{Environment.NewLine}" +
                    $"      Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.{res.Domain}{Environment.NewLine}" +
                    $"      Get-DnsClientServerAddress -AddressFamily IPv4; Test-NetConnection {res.DnsServers.FirstOrDefault()} -Port 389");
            var dc = lines.FirstOrDefault(l => l.StartsWith("DC:", StringComparison.OrdinalIgnoreCase)) ?? "found";
            var address = lines.FirstOrDefault(l => l.StartsWith("Address:", StringComparison.OrdinalIgnoreCase));
            Log.Ok($"Domain controller {dc.Replace("DC:", "").Trim()} {address?.Replace("Address:", "at").Trim()}");
        }

        /// <summary>
        /// True when this PC's DNS finds the domain's AD records (_ldap._tcp.dc._msdcs.DOMAIN). Only AD DNS has them, so a
        /// public DNS answering for the same name (a subdomain of the company's internet domain) cannot fake it. The domain's
        /// own A record is not used: it often lists only the DC's LAN address.
        /// </summary>
        private static async Task<bool> ResolvesToDc(JoinResponse res)
        {
            var r = await Sys.PowerShellAsync("""
                try {
                    $r = Resolve-DnsName -Type SRV ('_ldap._tcp.dc._msdcs.' + $env:SG_DOMAIN) -DnsOnly -QuickTimeout -ErrorAction Stop
                    if ($r | Where-Object { $_.Type -eq 'SRV' }) { 'yes' } else { 'no' }
                } catch { 'no' }
                """, new Dictionary<string, string> { ["SG_DOMAIN"] = res.Domain });
            return r.Output.Trim().EndsWith("yes", StringComparison.Ordinal);
        }
    }
}
