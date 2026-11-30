using ParadiseVPN.Core.Configuration;

namespace ParadiseVPN.App;

internal static class StartupDiagnostics
{
    public static void Write(string stage, Exception? exception = null)
    {
        try
        {
            Directory.CreateDirectory(AppOptions.LogDirectory);
            var detail = exception is null ? "" : $" ({exception.GetType().Name})";
            File.AppendAllText(Path.Combine(AppOptions.LogDirectory, "app.log"), $"{DateTimeOffset.Now:O} {stage}{detail}\n");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
