using System.Globalization;
using ParadiseVPN.Core.Configuration;

namespace ParadiseVPN.App;

internal static class AppLanguage
{
    public static string CurrentTag { get; private set; } = "ru-RU";
    public static bool IsEnglish => CurrentTag == "en-US";
    public static string Text(string russian, string english) => IsEnglish ? english : russian;

    public static void ApplySaved() => Apply(Preferences.Read("Language") ??
        (CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ru" ? "ru-RU" : "en-US"));

    public static void Set(string language)
    {
        Apply(language);
        Preferences.Write("Language", CurrentTag);
    }

    private static void Apply(string language)
    {
        CurrentTag = language == "en-US" ? "en-US" : "ru-RU";
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.GetCultureInfo(CurrentTag);
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.DefaultThreadCurrentCulture;
    }
}
