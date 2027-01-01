using Microsoft.Win32;

namespace OpenSentinel.UI.Settings;

/// <summary>Ob Benachrichtigungen in Windows für den Benutzer ausgeschaltet sind.</summary>
public interface IWindowsNotifications
{
    bool AreDisabled { get; }
}

/// <summary>Liest den Wert „ToastEnabled“ des angemeldeten Benutzers. Er wird nie geändert.</summary>
public sealed class RegistryWindowsNotifications(string subKey = RegistryWindowsNotifications.PushKey) : IWindowsNotifications
{
    public const string PushKey = @"Software\Microsoft\Windows\CurrentVersion\PushNotifications";
    public const string ValueName = "ToastEnabled";

    /// <summary>Nur der Wert 0 heißt aus; fehlt er, sind sie an.</summary>
    public bool AreDisabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
            return key?.GetValue(ValueName) is 0;
        }
    }
}
