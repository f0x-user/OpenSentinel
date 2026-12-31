using System.IO;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using OpenSentinel.UI.Settings;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Seite „Einstellungen“: nur das, was die Oberfläche selbst betrifft.</summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly UiSettingsStore _store;
    private readonly IAutostart _autostart;

    [ObservableProperty]
    public partial bool StartWithWindows { get; set; }

    [ObservableProperty]
    public partial bool NotifyMedium { get; set; }

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    public SettingsViewModel(UiSettingsStore store, IAutostart autostart)
    {
        _store = store;
        _autostart = autostart;
        NotifyMedium = store.Load().NotifyMedium;
        try
        {
            StartWithWindows = autostart.IsEnabled;
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Message = "Der Autostart-Eintrag kann nicht gelesen werden.";
        }
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        try
        {
            if (_autostart.IsEnabled != value)
            {
                _autostart.SetEnabled(value);
            }

            Message = "";
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Message = "Der Autostart-Eintrag kann nicht geändert werden.";
        }
    }

    partial void OnNotifyMediumChanged(bool value)
    {
        try
        {
            if (_store.Load().NotifyMedium != value)
            {
                _store.Save(new UiSettings(value));
            }

            Message = "";
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Message = "Die Einstellung kann nicht gespeichert werden.";
        }
    }

    private static bool IsAccessError(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or SecurityException;
}
