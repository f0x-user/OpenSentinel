using Microsoft.Win32;

namespace OpenSentinel.UI.Settings;

/// <summary>Start der Oberfläche mit Windows.</summary>
public interface IAutostart
{
    bool IsEnabled { get; }

    void SetEnabled(bool enabled);
}

/// <summary>Eintrag unter „Run“ des angemeldeten Benutzers; braucht keine Adminrechte.</summary>
public sealed class RegistryAutostart(string executablePath, string subKey = RegistryAutostart.RunKey) : IAutostart
{
    public const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ValueName = "OpenSentinel";

    private string Command => $"\"{executablePath}\" --tray";

    /// <summary>Nur wahr, wenn der Eintrag auf diese Installation zeigt.</summary>
    public bool IsEnabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(subKey);
            return string.Equals(key?.GetValue(ValueName) as string, Command, StringComparison.OrdinalIgnoreCase);
        }
    }

    public void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(subKey);
        if (enabled)
        {
            key.SetValue(ValueName, Command, RegistryValueKind.String);
        }
        else
        {
            key.DeleteValue(ValueName, throwOnMissingValue: false);
        }
    }
}
