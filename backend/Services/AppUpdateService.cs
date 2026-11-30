using System.Text;
using ParadiseVPN.Core.Networking;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace ParadiseVPN.Core.Services;

internal sealed record LinuxRelease(Version Version, string Notes, string Page, string? Asset, string? Digest, long Size, string? Signature);

internal sealed class AppUpdateService
{
    private const string Repository = "paradise-inc-off/Paradise-VPN-Linux";
    private const string ReleasePage = "https://github.com/" + Repository + "/releases";
    private const long MaxBytes = 750 * 1024 * 1024;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(25) };

    public AppUpdateService()
    {
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("ParadiseVPN-Linux");
        _http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
    }

    public async Task<LinuxRelease?> LatestAsync()
    {
        using var response = await _http.GetAsync($"https://api.github.com/repos/{Repository}/releases/latest", HttpCompletionOption.ResponseHeadersRead);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await BoundedHttpContent.ReadAsync(response.Content, 2 * 1024 * 1024, CancellationToken.None));
        var root = json.RootElement;
        var tag = root.GetProperty("tag_name").GetString();
        if (!Version.TryParse(tag?.TrimStart('v', 'V'), out var version))
            throw new InvalidDataException("Invalid Linux release version.");
        var page = ReleasePage + "/tag/" + Uri.EscapeDataString(tag!);
        var notes = root.TryGetProperty("body", out var body) ? body.GetString() ?? "" : "";
        var assets = root.GetProperty("assets").EnumerateArray().ToArray();
        foreach (var asset in assets)
        {
            var name = asset.GetProperty("name").GetString();
            if (name != "Paradise-VPN-Linux-x86_64.AppImage" ||
                !assets.Any(item => item.GetProperty("name").GetString() == name + ".sig"))
                continue;
            var url = "https://github.com/" + Repository + "/releases/download/" +
                Uri.EscapeDataString(tag!) + "/" + Uri.EscapeDataString(name);
            var digest = asset.TryGetProperty("digest", out var hash) ? hash.GetString() : null;
            var size = asset.GetProperty("size").GetInt64();
            if (digest is { Length: 71 } && digest.StartsWith("sha256:", StringComparison.Ordinal) &&
                digest.AsSpan(7).IndexOfAnyExcept("0123456789ABCDEFabcdef") < 0 && size is > 0 and <= MaxBytes)
                return new(version, notes, page, url, digest[7..], size, url + ".sig");
        }
        return new(version, notes, page, null, null, 0, null);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    public async Task InstallAsync(LinuxRelease release, string appImage)
    {
        if (release.Asset is null || release.Digest is null || release.Signature is null || !Path.IsPathFullyQualified(appImage) ||
            !File.Exists(appImage) || new FileInfo(appImage).LinkTarget is not null)
            throw new InvalidOperationException("The AppImage cannot be updated in place.");
        await VerifyReleaseSignatureAsync(release);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(15));
        using var response = await _http.GetAsync(release.Asset, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        response.EnsureSuccessStatusCode();
        using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
        var staging = appImage + "." + Guid.NewGuid().ToString("N");
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var bytes = new byte[128 * 1024];
            long total = 0;
            await using (var output = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                int count;
                while ((count = await input.ReadAsync(bytes, timeout.Token)) != 0)
                {
                    total += count;
                    if (total > release.Size)
                        throw new InvalidDataException("AppImage size mismatch.");
                    hash.AppendData(bytes.AsSpan(0, count));
                    await output.WriteAsync(bytes.AsMemory(0, count), timeout.Token);
                }
                if (total != release.Size || !Convert.ToHexString(hash.GetHashAndReset()).Equals(release.Digest, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("AppImage SHA-256 mismatch.");
                output.Flush(flushToDisk: true);
            }
            File.SetUnixFileMode(staging, File.GetUnixFileMode(appImage) & (UnixFileMode)0x1ff);
            File.Move(staging, appImage, overwrite: true);
        }
        finally { File.Delete(staging); }
    }
    private async Task VerifyReleaseSignatureAsync(LinuxRelease release)
    {
        using var response = await _http.GetAsync(release.Signature!, HttpCompletionOption.ResponseHeadersRead);
        response.EnsureSuccessStatusCode();
        var encoded = await BoundedHttpContent.ReadAsync(response.Content, 1024, CancellationToken.None);
        var signature = Convert.FromBase64String(encoded.Trim());
        var name = Path.GetFileName(new Uri(release.Asset!).AbsolutePath);
        var manifest = FormattableString.Invariant($"{release.Version}\n{name}\n{release.Digest!.ToLowerInvariant()}\n{release.Size}\n");
        using var stream = typeof(AppUpdateService).Assembly.GetManifestResourceStream("ParadiseVPN.UpdateSigningKey")
            ?? throw new InvalidOperationException("Missing release signing public key.");
        using var reader = new StreamReader(stream);
        using var key = ECDsa.Create();
        key.ImportFromPem(await reader.ReadToEndAsync());
        if (!key.VerifyData(Encoding.UTF8.GetBytes(manifest), signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            throw new InvalidDataException("Release signature verification failed.");
    }

}
