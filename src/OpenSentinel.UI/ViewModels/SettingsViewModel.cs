using System.IO;
using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Designs;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Ein Design in der Auswahlliste; der Name wechselt mit der Sprache.</summary>
public sealed partial class DesignOption(string id, string textKey) : ObservableObject
{
    public string Id { get; } = id;

    internal string TextKey { get; } = textKey;

    [ObservableProperty]
    public partial string Name { get; internal set; } = "";

    public override string ToString() => Name;
}

/// <summary>
/// Seite „Einstellungen“: Änderbar ist nur, was die Oberfläche selbst betrifft. Vom Dienst und von Windows wird
/// nur angezeigt.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly UiSettingsStore _store;
    private readonly IAutostart _autostart;
    private readonly IWindowsNotifications _notifications;

    private readonly Localizer _text;
    private bool? _reportSigned;
    private string? _messageKey;
    private string _designId;

    [ObservableProperty]
    public partial DesignOption SelectedDesign { get; set; }

    [ObservableProperty]
    public partial bool StartWithWindows { get; set; }

    /// <summary>Meldestufe 1 (nur Kritisch) bis 5 (auch Information). Der Dienst kennt sie nicht.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MinimumLevel), nameof(NotifyLevelName), nameof(NotifyLevelHint), nameof(NotifyLevelSummary))]
    [NotifyPropertyChangedFor(nameof(IsCriticalOnly))]
    public partial int NotifyLevel { get; set; }

    [ObservableProperty]
    public partial LanguageOption SelectedLanguage { get; set; }

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    [ObservableProperty]
    public partial bool NotificationsDisabled { get; private set; }

    /// <summary>„an“, „aus“ oder ohne Verbindung zum Dienst „unbekannt“.</summary>
    [ObservableProperty]
    public partial string ReportSignedSystemProfiling { get; private set; } = "";

    public SettingsViewModel(UiSettingsStore store, IAutostart autostart, IWindowsNotifications notifications, Localizer? text = null)
    {
        _store = store;
        _autostart = autostart;
        _notifications = notifications;
        _text = text ?? new Localizer();
        SelectedLanguage = Languages.First(language => language.Code == _text.Language);
        SetServiceStatus(null);
        ReadWindowsNotifications();
        var stored = store.Load();
        _designId = Design.Find(stored.Design).Id;
        Designs = [.. Design.All.Select(design => new DesignOption(design.Id, design.TextKey))];
        NameDesigns();
        SelectedDesign = Designs.First(design => design.Id == _designId);
        NotifyLevel = stored.NotifyLevel;
        try
        {
            StartWithWindows = autostart.IsEnabled;
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Report("Settings.AutostartReadError");
        }
    }

    public IReadOnlyList<LanguageOption> Languages { get; } = Localizer.Languages;

    public IReadOnlyList<DesignOption> Designs { get; }

    /// <summary>Ein anderes Design wurde gewählt; mit seiner Kennung.</summary>
    public event Action<string>? DesignChanged;

    /// <summary>Die Karte „Export“; setzt das Hauptfenster.</summary>
    public ExportViewModel? Export { get; internal set; }

    internal Localizer Text => _text;

    /// <summary>Ab dieser Stufe wird gemeldet.</summary>
    public RiskLevel MinimumLevel => RiskLevel.Critical + 1 - NotifyLevel;

    public string NotifyLevelName => _text[$"Settings.Level{NotifyLevel}"];

    public string NotifyLevelHint => _text[$"Settings.Level{NotifyLevel}Hint"];

    /// <summary>Beschreibung des Reglers für Vorleseprogramme, die sonst nur die Zahl nennen.</summary>
    public string NotifyLevelSummary => $"{NotifyLevelName}. {NotifyLevelHint}";

    /// <summary>Auf dieser Stufe bleibt auch Hoch ohne Meldung.</summary>
    public bool IsCriticalOnly => MinimumLevel == RiskLevel.Critical;

    /// <summary>Bildet die angezeigten Texte in der neuen Sprache neu.</summary>
    public void Relocalize()
    {
        ShowServiceStatus();
        Report(_messageKey);
        OnPropertyChanged(nameof(NotifyLevelName));
        OnPropertyChanged(nameof(NotifyLevelHint));
        OnPropertyChanged(nameof(NotifyLevelSummary));
        NameDesigns();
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
    public void SetServiceStatus(StatusResponse? status)
    {
        _reportSigned = status?.ReportSignedSystemProfiling;
        ShowServiceStatus();
    }

    private void ShowServiceStatus() => ReportSignedSystemProfiling = _text[_reportSigned switch
    {
        true => "Common.On",
        false => "Common.Off",
        null => "Common.Unknown",
    }];

    private void NameDesigns()
    {
        foreach (var design in Designs)
        {
            design.Name = _text[design.TextKey];
        }
    }

    partial void OnSelectedDesignChanged(DesignOption value)
    {
        // Baut ein Fenster ab, darf seine Liste die Wahl nicht leeren.
        if (value is null)
        {
            SelectedDesign = Designs.First(design => design.Id == _designId);
            return;
        }

        // Der Start selbst speichert nichts.
        if (value.Id == _designId)
        {
            return;
        }

        _designId = value.Id;
        Save(settings => settings with { Design = value.Id });
        DesignChanged?.Invoke(value.Id);
    }

    private void Report(string? key)
    {
        _messageKey = key;
        Message = key is null ? "" : _text[key];
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        try
        {
            if (_autostart.IsEnabled != value)
            {
                _autostart.SetEnabled(value);
            }

            Report(null);
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Report("Settings.AutostartWriteError");
        }
    }

    partial void OnNotifyLevelChanged(int value) => Save(settings => settings with { NotifyLevel = value });

    partial void OnSelectedLanguageChanged(LanguageOption value)
    {
        // Beim Neuaufbau der Auswahlliste kann kurz nichts gewählt sein. Der Start selbst speichert nichts.
        if (value is null || value.Code == _text.Language)
        {
            return;
        }

        _text.Language = value.Code;
        Save(settings => settings with { Language = value.Code });
    }

    private void Save(Func<UiSettings, UiSettings> change)
    {
        try
        {
            var current = _store.Load();
            if (change(current) is var changed && changed != current)
            {
                _store.Save(changed);
            }

            Report(null);
        }
        catch (Exception exception) when (IsAccessError(exception))
        {
            Report("Settings.SaveError");
        }
    }

    private static bool IsAccessError(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or SecurityException;
}
