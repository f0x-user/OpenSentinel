using System.IO;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Settings;

namespace OpenSentinel.UI.ViewModels;

/// <summary>
/// Seite „Einstellungen“: Änderbar ist nur, was die Oberfläche selbst betrifft. Vom Dienst und von Windows wird
/// nur angezeigt.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly UiSettingsStore _store;
    private readonly IAutostart _autostart;
    private readonly IWindowsNotifications _notifications;

    [ObservableProperty]
    public partial bool StartWithWindows { get; set; }

    [ObservableProperty]
    public partial bool NotifyMedium { get; set; }

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    [ObservableProperty]
    public partial bool NotificationsDisabled { get; private set; }

    /// <summary>„an“, „aus“ oder ohne Verbindung zum Dienst „unbekannt“.</summary>
    [ObservableProperty]
    public partial string ReportSignedSystemProfiling { get; private set; } = Unknown;

    private const string Unknown = "unbekannt";

    public SettingsViewModel(UiSettingsStore store, IAutostart autostart, IWindowsNotifications notifications)
    {
        _store = store;
        _autostart = autostart;
        _notifications = notifications;
        ReadWindowsNotifications();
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

    /// <summary>Liest den Stand von Windows neu; bei einem Lesefehler erscheint kein Hinweis.</summary>
    public void ReadWindowsNotifications()
    {
        try
        {
            NotificationsDisabled = _notifications.AreDisabled;
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            NotificationsDisabled = false;
        }
    }

    /// <summary>Übernimmt die Angaben des Dienstes; ohne Angabe sind sie unbekannt.</summary>
    public void SetServiceStatus(StatusResponse? status) =>
        ReportSignedSystemProfiling = status is null ? Unknown : status.ReportSignedSystemProfiling ? "an" : "aus";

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
