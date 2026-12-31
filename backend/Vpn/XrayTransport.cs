using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ParadiseVPN.App;
using ParadiseVPN.Core.Configuration;

namespace ParadiseVPN.Core.Vpn;

internal interface IVpnTransport : IAsyncDisposable
{
    bool IsRunning { get; }
    Task ConnectAsync(string configJson, CancellationToken cancellationToken);
    Task<bool> CheckRunningAsync();
    Task<bool> CheckRouteAsync(ConnectivityProbe probe, CancellationToken token);
    Task DisconnectAsync();
}

public sealed class XrayTransport : IVpnTransport
{
    public Task<bool> CheckRouteAsync(ConnectivityProbe probe, CancellationToken token) => probe.CheckAsync(token);
    public const string InterfaceName = "ParadiseVPN";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Process? _process;

    public bool IsRunning => _process is { HasExited: false };
    public Task<bool> CheckRunningAsync() => Task.FromResult(IsRunning && InterfaceExists);
    private static bool InterfaceExists => Directory.Exists("/sys/class/net/" + InterfaceName);
    private static string RuntimePath => Path.Combine(AppContext.BaseDirectory, "Xray");

    public async Task ConnectAsync(string configJson, CancellationToken cancellationToken)
    {
        // A rejected replacement must leave the current tunnel untouched.
        using var document = JsonDocument.Parse(configJson);
        var config = JsonSerializer.Serialize(document.RootElement);
        await ValidateAsync("validate-profile", [], config, cancellationToken);
        await ValidateAsync("xray", ["run", "-test", "-format", "json", "-c", "stdin:"], config, cancellationToken);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await StopAsync();
            cancellationToken.ThrowIfCancellationRequested();
            if (!Path.Exists("/dev/net/tun"))
                throw new InvalidOperationException(AppLanguage.Text("Устройство /dev/net/tun недоступно.", "/dev/net/tun is unavailable."));
            if (InterfaceExists)
                throw new InvalidOperationException(AppLanguage.Text("Интерфейс ParadiseVPN уже используется.", "The ParadiseVPN interface is already in use."));
            var helper = Path.Combine(RuntimePath, "run-xray");
            const string installedHelper = "/usr/lib/paradise-vpn/tun-launch";
            var info = InstalledHelperMatches(installedHelper)
                ? StartInfo("pkexec", [installedHelper])
                : StartInfo("pkexec", ["/usr/bin/setpriv", "--reuid", GetUserId().ToString(),
                    "--regid", GetGroupId().ToString(), "--init-groups", "--reset-env",
                    "--bounding-set=-all,+net_admin,+net_raw", "--inh-caps=-all,+net_admin,+net_raw",
                    "--ambient-caps=-all,+net_admin,+net_raw", "--no-new-privs", "--", helper, "tun"]);
            try { _process = Process.Start(info)!; }
            catch (System.ComponentModel.Win32Exception)
            {
                throw new InvalidOperationException(AppLanguage.Text("Для TUN нужны pkexec и агент Polkit.", "TUN requires pkexec and a Polkit agent."));
            }

            var output = _process.StandardOutput;
            var errors = _process.StandardError;
            _ = DrainAsync(output);
            _ = DrainAsync(errors);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(65));
            try
            {
                await _process.StandardInput.BaseStream.WriteAsync(Encoding.UTF8.GetBytes(config + "\n"), deadline.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(AppLanguage.Text("Истекло время ожидания Polkit.", "Timed out waiting for Polkit."));
            }
            catch (IOException) when (_process.HasExited) { }

            while (!deadline.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_process.HasExited)
                {
                    if (_process.ExitCode is 126 or 127)
                        throw new InvalidOperationException(AppLanguage.Text("Polkit не разрешил запуск TUN.", "Polkit did not authorize TUN startup."));
                    throw new InvalidOperationException(AppLanguage.Text("Xray завершился при запуске. Откройте журнал приложения.", "Xray exited during startup. See the application log."));
                }

                if (InterfaceExists)
                {
                    await Task.Delay(450, cancellationToken);
                    if (IsRunning)
                        return;
                }
                await Task.Delay(150, cancellationToken);
            }
            cancellationToken.ThrowIfCancellationRequested();
            throw new TimeoutException(AppLanguage.Text("Истекло время ожидания запуска Xray.", "Timed out waiting for Xray to start."));
        }
        catch
        {
            await StopAsync();
            throw;
        }
        finally { _gate.Release(); }
    }

    private const string ProfileRejection = "Xray profile rejected by the privileged helper";

    private static async Task ValidateAsync(string program, string[] arguments, string config, CancellationToken cancellationToken)
    {
        using var process = Process.Start(StartInfo(Path.Combine(RuntimePath, program), arguments))!;
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            await process.StandardInput.WriteLineAsync(config.AsMemory(), timeout.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
            if (process.ExitCode != 0)
            {
                var diagnostics = await errors;
                await output;
                if (program == "validate-profile")
                {
                    var reason = diagnostics.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                        .Select(line => line.Trim()).FirstOrDefault(IsProfileRejection);
                    WriteLog(reason ?? ProfileRejection);
                    throw new InvalidOperationException(AppLanguage.Text(
                        "Профиль подписки не прошёл проверку безопасности. Откройте журнал приложения.",
                        "The subscription profile did not pass security validation. See the application log."));
                }
                WriteLog("Xray configuration check failed.");
                throw new InvalidOperationException(AppLanguage.Text("Xray отклонил профиль. Откройте журнал приложения.", "Xray rejected the profile. See the application log."));
            }
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
                await process.WaitForExitAsync();
            }
        }
    }

    private static bool InstalledHelperMatches(string launcher)
    {
        var directory = Path.GetDirectoryName(launcher)!;
        if (!File.Exists(launcher) || !File.Exists(Path.Combine(directory, "validate-profile")))
            return false;
        try
        {
            foreach (var file in new[] { "xray", "run-xray", "validate-profile" })
            {
                using var installed = File.OpenRead(Path.Combine(directory, file));
                using var bundled = File.OpenRead(Path.Combine(RuntimePath, file));
                if (!SHA256.HashData(installed).AsSpan().SequenceEqual(SHA256.HashData(bundled)))
                    return false;
            }
            return true;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private static ProcessStartInfo StartInfo(string program, string[] arguments)
    {
        var info = new ProcessStartInfo(program) {
            WorkingDirectory = RuntimePath, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        info.Environment["XRAY_LOCATION_ASSET"] = RuntimePath;
        foreach (var argument in arguments)
            info.ArgumentList.Add(argument);
        return info;
    }

    private static async Task DrainAsync(StreamReader reader)
    {
        try
        {
            while (await reader.ReadLineAsync() is { } line)
            {
                if (line.Contains(" started", StringComparison.Ordinal) && line.Contains("core: Xray", StringComparison.Ordinal))
                    WriteLog("Xray started.");
                else if (IsProfileRejection(line))
                    WriteLog(line);
            }
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    private static bool IsProfileRejection(string line) => line.Length <= 160 &&
        (line == ProfileRejection || line.StartsWith(ProfileRejection + ": ", StringComparison.Ordinal));

    internal static void WriteLog(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return;
        try
        {
            Directory.CreateDirectory(AppOptions.LogDirectory);
            var path = Path.Combine(AppOptions.LogDirectory, "xray-status.log");
            if (File.Exists(path) && new FileInfo(path).Length >= 256 * 1024)
                File.Move(path, path + ".1", overwrite: true);
            File.AppendAllText(path,
                $"{DateTimeOffset.Now:O} {message.TrimEnd()}{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    public async Task DisconnectAsync()
    {
        await _gate.WaitAsync();
        try { await StopAsync(); }
        finally { _gate.Release(); }
    }

    private async Task StopAsync()
    {
        if (_process is not { } process)
            return;
        try { process.StandardInput.Close(); }
        catch (IOException) { }
        if (!process.HasExited)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(7));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception && process.HasExited) { }
                await process.WaitForExitAsync();
            }
        }
        _process = null;
        process.Dispose();
    }

    [DllImport("libc", EntryPoint = "getuid")]
    private static extern uint GetUserId();

    [DllImport("libc", EntryPoint = "getgid")]
    private static extern uint GetGroupId();

    public async ValueTask DisposeAsync() => await DisconnectAsync();
}
