using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ServerGuard.Core.Distribution;

namespace ServerGuard.Agent.Distribution;

public enum SourceOutcome { Dp, Hq, Busy }

/// <summary>Downloads a file from the branch distribution point first; on any failure (no answer in 5 s, refused ticket, missing file,
/// certificate or SHA-256 mismatch) it reports why and downloads from HQ. A busy distribution point (503) means "ask again later",
/// not HQ.</summary>
public sealed class SourceDownloader(HttpMessageHandler? dpHandler = null)
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    public static bool ThumbprintMatches(X509Certificate? cert, string thumbprint) =>
        cert is not null && string.Equals(cert.GetCertHashString(), thumbprint, StringComparison.OrdinalIgnoreCase);

    public async Task<SourceOutcome> DownloadAsync(IReadOnlyList<PackageSource>? sources, string sha256, string target, Func<CancellationToken, Task> hq,
        Func<DpFallbackReport, Task> reportFallback, CancellationToken ct)
    {
        foreach (var s in sources ?? [])
        {
            string reason;
            try
            {
                using var http = Client(s);
                using var req = new HttpRequestMessage(HttpMethod.Get, s.Url);
                req.Headers.Add("X-SG-Ticket", s.Ticket);
                using var res = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                if (res.StatusCode == System.Net.HttpStatusCode.ServiceUnavailable) return SourceOutcome.Busy;
                if (res.IsSuccessStatusCode)
                {
                    await using (var output = File.Create(target))
                        await res.Content.CopyToAsync(output, ct);
                    string hash;
                    await using (var input = File.OpenRead(target))
                        hash = Convert.ToHexString(await SHA256.HashDataAsync(input, ct));
                    if (string.Equals(hash, sha256, StringComparison.OrdinalIgnoreCase)) return SourceOutcome.Dp;
                    File.Delete(target);
                    reason = "the file from the distribution point did not match its SHA-256";
                }
                else reason = $"the distribution point answered HTTP {(int)res.StatusCode}";
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or AuthenticationException or UnauthorizedAccessException
                or TaskCanceledException && !ct.IsCancellationRequested)
            {
                reason = ex.Message;
            }
            AgentLog.Write($"Distribution point not used for {sha256[..12]}: {reason}; downloading from HQ.");
            try { await reportFallback(new DpFallbackReport(sha256, reason)); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException) { }
            break;
        }
        await hq(ct);
        return SourceOutcome.Hq;
    }

    private HttpClient Client(PackageSource s)
    {
        if (dpHandler is not null) return new HttpClient(dpHandler, disposeHandler: false);
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = ConnectTimeout,
            SslOptions = { RemoteCertificateValidationCallback = (_, cert, _, _) => ThumbprintMatches(cert, s.Thumbprint) },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromHours(3) };
    }
}
