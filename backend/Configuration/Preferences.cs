namespace ParadiseVPN.Core.Configuration;

internal static class Preferences
{
    public static string? Read(string key)
    {
        try { return File.ReadAllText(Path.Combine(AppOptions.DataDirectory, "settings", key)); }
        catch (IOException) { return null; }
    }

    public static void Write(string key, string value)
    {
        var directory = Path.Combine(AppOptions.DataDirectory, "settings");
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, key);
        var temporary = target + "." + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temporary, value);
            File.Move(temporary, target, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }
}
