using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text.Json;
using ParadiseVPN.App;
using ParadiseVPN.App.ViewModels;
using ParadiseVPN.Core.Configuration;

umask(0x3f); // New app files are private to the current user.
Directory.CreateDirectory(AppOptions.DataDirectory);
AppLanguage.ApplySaved();
var context = new DesktopContext();
SynchronizationContext.SetSynchronizationContext(context);
var bridge = new DesktopBridge(new MainViewModel());
bridge.Start();
var loop = RunAsync();
while (!loop.IsCompleted)
    context.RunOne();
loop.GetAwaiter().GetResult();

async Task RunAsync()
{
    using var ticker = new PeriodicTimer(TimeSpan.FromMilliseconds(750));
    _ = TickAsync(ticker);
    try
    {
        using var inputStream = new StreamReader(Console.OpenStandardInput());
        while (await inputStream.ReadLineAsync() is { } json)
        {
            try
            {
                using var input = JsonDocument.Parse(json);
                var root = input.RootElement;
                if (root.TryGetProperty("hostAccent", out var accent))
                    bridge.SetAppearance(accent.GetString() ?? "#FFD60A", root.GetProperty("hostDark").GetBoolean());
                else
                    _ = bridge.ReceiveAsync(json);
            }
            catch (JsonException) { }
        }
    }
    finally { await bridge.StopAsync(); }
}

async Task TickAsync(PeriodicTimer timer)
{
    while (await timer.WaitForNextTickAsync())
    {
        try { bridge.Tick(); }
        catch (Exception exception) { StartupDiagnostics.Write("UI update failed.", exception); }
    }
}

[DllImport("libc")]
static extern uint umask(uint mask);

sealed class DesktopContext : SynchronizationContext
{
    private readonly BlockingCollection<(SendOrPostCallback callback, object? state)> _queue = new();

    public override void Post(SendOrPostCallback callback, object? state) => _queue.Add((callback, state));

    public void RunOne()
    {
        var (callback, state) = _queue.Take();
        callback(state);
    }
}
