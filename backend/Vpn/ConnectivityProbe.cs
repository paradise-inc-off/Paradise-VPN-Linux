using System.Net;

namespace ParadiseVPN.Core.Vpn;

public static class ConnectivityProbe
{
    // These are reachability checks, not routing rules or proof of the exit IP.
    public static async Task<bool> CheckAsync(CancellationToken cancellationToken)
    {
        using var handler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
        foreach (var url in new[] { "https://cp.cloudflare.com/generate_204", "https://www.gstatic.com/generate_204" })
        {
            try
            {
                using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                if (response.StatusCode == HttpStatusCode.NoContent) return true;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
            catch (HttpRequestException) { }
        }
        cancellationToken.ThrowIfCancellationRequested();
        return false;
    }
}
