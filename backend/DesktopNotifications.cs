using System.Diagnostics;

namespace ParadiseVPN.App.Services;

internal static class DesktopNotifications
{
    public static void Show(string title, string body)
    {
        var info = new ProcessStartInfo("notify-send");
        foreach (var argument in new[] { "--app-name=Paradise VPN", "--", title, body })
            info.ArgumentList.Add(argument);
        try { using var process = Process.Start(info); }
        catch (System.ComponentModel.Win32Exception) { }
    }
}
