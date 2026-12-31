using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ParadiseVPN.Core.Vpn;

/// <summary>Reserve source ports for this tunnel's HTTPS checks. Xray routes it
/// to the main VPN exit even when the user has selected only a few sites or apps.</summary>
public sealed class ConnectivityProbe : IDisposable
{
    private static readonly Uri[] Targets =
    [
        new("https://cp.cloudflare.com/generate_204"),
        new("https://www.gstatic.com/generate_204"),
        new("https://1.1.1.1/cdn-cgi/trace")
    ];

    // A closed connection can keep its TCP tuple in TIME_WAIT for a minute.
    // Even at the shortest retry interval (4 seconds), avoid reusing that tuple.
    private readonly List<Socket> _reservations = [];
    public IReadOnlyList<int> Ports { get; }
    private int _round;

    public ConnectivityProbe()
    {
        try
        {
            var ports = new List<int>();
            while (ports.Count < 16)
            {
                var socket = NewSocket();
                _reservations.Add(socket);
                socket.Bind(new IPEndPoint(IPAddress.Any, 0));
                ports.Add(((IPEndPoint)socket.LocalEndPoint!).Port);
            }
            Ports = ports;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        return socket;
    }

    internal async ValueTask<Stream> OpenAsync(string device, DnsEndPoint endpoint, int port, CancellationToken token)
    {
        var socket = NewSocket();
        try
        {
            // Linux SOL_SOCKET/SO_BINDTODEVICE. Never retry over the host default route.
            socket.SetRawSocketOption(1, 25, Encoding.ASCII.GetBytes(device + "\0"));
            socket.Bind(new IPEndPoint(IPAddress.Any, port));
            var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, AddressFamily.InterNetwork, token);
            if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
            await socket.ConnectAsync(new IPEndPoint(addresses[0], endpoint.Port), token);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public async Task<bool> CheckAsync(CancellationToken token)
    {
        var port = Ports[_round];
        _round = (_round + 1) % Ports.Count;
        using var handler = new SocketsHttpHandler
        {
            ConnectCallback = (context, ct) => OpenAsync(XrayTransport.InterfaceName, context.DnsEndPoint, port, ct),
            UseProxy = false, AllowAutoRedirect = false, UseCookies = false
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        return await CheckAsync(http, token, XrayTransport.WriteLog);
    }

    internal static async Task<bool> CheckAsync(HttpClient http, CancellationToken token, Action<string>? log = null)
    {
        foreach (var target in Targets)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using var response = await http.GetAsync(target, HttpCompletionOption.ResponseHeadersRead, token);
                // The last HTTPS endpoint needs no system DNS. Never read or log its body.
                var expected = target.HostNameType == UriHostNameType.IPv4 ? HttpStatusCode.OK : HttpStatusCode.NoContent;
                if (response.StatusCode == expected) return true;
                log?.Invoke($"Probe {target.Host}: HTTP {(int)response.StatusCode}");
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                log?.Invoke($"Probe {target.Host}: timeout");
            }
            catch (HttpRequestException error)
            {
                var detail = error.GetBaseException() is SocketException socket
                    ? socket.SocketErrorCode.ToString() : error.HttpRequestError.ToString();
                log?.Invoke($"Probe {target.Host}: {detail}");
            }
        }
        token.ThrowIfCancellationRequested();
        return false;
    }

    public void Dispose()
    {
        foreach (var socket in _reservations) socket.Dispose();
    }
}
