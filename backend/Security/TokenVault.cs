using System.Diagnostics;
using System.Text.Json;
using ParadiseVPN.Core.Models;
using ParadiseVPN.Core.Configuration;

namespace ParadiseVPN.Core.Security;

public sealed class TokenVault
{
    private const string LoggedOut = "SessionLoggedOut";
    private StoredSession? _session;
    private bool _loaded;

    public StoredSession? Load()
    {
        if (!_loaded)
        {
            _loaded = true;
            if (Preferences.Read(LoggedOut) == "1") return null;
            var value = Run(null, "lookup", "application", "paradise-vpn");
            if (!string.IsNullOrWhiteSpace(value))
            {
                try { _session = JsonSerializer.Deserialize<StoredSession>(value); }
                catch (JsonException) { }
            }
        }
        return _session;
    }

    public void Save(StoredSession session)
    {
        _loaded = true;
        _session = session;
        if (Run(JsonSerializer.Serialize(session), "store", "--label=Paradise VPN", "application", "paradise-vpn") is not null)
            Preferences.Write(LoggedOut, "0");
    }

    public void Clear()
    {
        _loaded = true;
        _session = null;
        try { Preferences.Write(LoggedOut, "1"); }
        finally { Run(null, "clear", "application", "paradise-vpn"); }
    }

    private static string? Run(string? secret, params string[] arguments)
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS")))
            return null;

        var info = new ProcessStartInfo("/usr/bin/secret-tool") {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var argument in arguments)
            info.ArgumentList.Add(argument);
        try
        {
            using var process = Process.Start(info)!;
            var result = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            if (secret is not null)
                process.StandardInput.Write(secret);
            process.StandardInput.Close();
            if (!process.WaitForExit(3500))
            {
                process.Kill();
                return null;
            }
            return process.ExitCode == 0 ? result.GetAwaiter().GetResult() : null;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            return null;
        }
    }
}
