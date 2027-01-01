using System.Globalization;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

/// <summary>Umschalten der Sprache, während die Oberfläche läuft.</summary>
public sealed class LanguageSwitchTests : IDisposable
{
    private readonly TempDirectory _directory = new();
    private readonly FakeClient _client = new();
    private readonly Localizer _text = new();
    private readonly UiSettingsStore _store;
    private readonly MainViewModel _main;

    public LanguageSwitchTests()
    {
        _store = new UiSettingsStore(_directory.File("ui.json"));
        _main = new MainViewModel(
            _client, _client, new FixedTime(),
            new SettingsViewModel(_store, new FakeAutostart(), new FakeWindowsNotifications(), _text));
    }

    public void Dispose() => _directory.Dispose();

    private void SwitchTo(string code) =>
        _main.Settings.SelectedLanguage = _main.Settings.Languages.Single(language => language.Code == code);

    [Fact]
    public async Task Geladene_Ansichten_wechseln_ohne_neuen_Abruf_und_ohne_Meldung()
    {
        await _main.RefreshAsync();
        _main.SelectedPage = PageKind.Alerts;
        _main.Alerts.Selected = _main.Alerts.Items[0];
        _main.Alerts.SelectedFilter = _main.Alerts.Filters.Single(filter => filter.Level == RiskLevel.Critical);
        var filter = _main.Alerts.SelectedFilter;
        var notified = 0;
        _main.AlertsUpdated += _ => notified++;
        var requests = _client.Requests.Count;

        SwitchTo("en");

        Assert.Equal((requests, 0, PageKind.Alerts), (_client.Requests.Count, notified, _main.SelectedPage));
        Assert.Equal("Monitoring is running", _main.StatusTitle);
        Assert.Contains("OpenSentinel", _main.ToolTip, StringComparison.Ordinal);
        Assert.Equal("Critical", filter.Name);
        Assert.Same(filter, _main.Alerts.SelectedFilter);
        Assert.Equal("Critical", Assert.Single(_main.Alerts.Items).LevelText);
        Assert.Equal("Observed", _main.Alerts.Detail!.Steps[0].Kind);
        Assert.Equal("17.9 MB (18,734,112 bytes)", _main.Alerts.Detail.Steps[1].Bytes);
        Assert.Equal("312 MB of 2 GB", _main.Overview.Storage);
        Assert.Equal("running", _main.Overview.Sources[0].State);
        Assert.Equal("en", _store.Load().Language);

        SwitchTo("de");

        Assert.Equal("Überwachung läuft", _main.StatusTitle);
        Assert.Equal("Kritisch", filter.Name);
        Assert.Equal("Beobachtet", _main.Alerts.Detail!.Steps[0].Kind);
        Assert.Equal((requests, 0), (_client.Requests.Count, notified));
    }

    [Fact]
    public async Task Zeitleiste_behaelt_Auswahl_und_uebertraegt_die_Eingaben()
    {
        var timeline = _main.Timeline;
        timeline.SelectedRange = timeline.Ranges.Single(range => range.Range == TimeRange.Custom);
        timeline.FromText = "02.03.2026 08:30";
        timeline.ToText = "unverständlich";
        timeline.SetProcess(SampleData.Key(4001), null);
        await timeline.SearchAsync();
        Assert.Contains("TT.MM.JJJJ", timeline.Message, StringComparison.Ordinal);
        timeline.ToText = "03.03.2026 08:30";
        await timeline.SearchAsync();
        timeline.Selected = timeline.Rows[0];
        var requests = _client.Requests.Count;

        SwitchTo("en");

        Assert.Equal(("02/03/2026 08:30", "03/03/2026 08:30"), (timeline.FromText, timeline.ToText));
        Assert.Equal("PID 4001 (unknown) (PID 4001)", timeline.ProcessName);
        Assert.StartsWith("Alert (", timeline.Rows[0].Kind, StringComparison.Ordinal);
        Assert.Same(timeline.Rows[0], timeline.Selected);
        Assert.Equal(TimeRange.Custom, timeline.SelectedRange.Range);
        Assert.Equal(requests, _client.Requests.Count);

        await timeline.SearchAsync();

        var sent = Assert.IsType<TimelineRequest>(_client.Requests[^1]);
        Assert.Equal(new DateTime(2026, 3, 2, 6, 30, 0, DateTimeKind.Utc), sent.FromUtc);
    }

    [Fact]
    public async Task Prozesse_und_Popup_wechseln_mit()
    {
        var offline = new FakeClient
        {
            Answer = (_, _) => Task.FromException<PipeResponse>(
                new UI.Connection.ConnectionException(UI.Connection.ConnectionFailure.Broken)),
        };
        var popup = new PopupViewModel(offline, new FixedTime(), _text);
        await popup.AddAsync([SampleData.Alert(2, RiskLevel.High)]);
        await _main.Processes.RefreshAsync();
        _main.Processes.Selected = _main.Processes.Rows.First(row => row.Pid == 4001);

        SwitchTo("en");

        Assert.Equal("not known", popup.Current!.Target);
        Assert.Equal("Alert 1 of 1", popup.Position);
        Assert.Equal("High", popup.Current.Alert.LevelText);
        Assert.Contains("running processes", _main.Processes.Summary, StringComparison.Ordinal);
        Assert.Contains(_main.Processes.Detail!.Facts, fact => fact.Label == "Path");
        Assert.Contains(_main.Processes.Rows, row => row.Name == "PID 4 (unknown)");
    }

    [Theory]
    [InlineData("de", "en-US", "de")]
    [InlineData("xx", "de-AT", "de")]
    [InlineData(null, "en-US", "en")]
    [InlineData(null, "fr-FR", "en")]
    [InlineData(null, "de-CH", "de")]
    public void Erste_Wahl_folgt_Windows_sonst_Englisch(string? stored, string windows, string expected) =>
        Assert.Equal(expected, Localizer.Choose(stored, CultureInfo.GetCultureInfo(windows)));

    [Fact]
    public void Der_Start_speichert_keine_Sprache_und_eine_unbekannte_aendert_nichts()
    {
        _text.Language = "fr";

        Assert.Equal("de", _text.Language);
        Assert.Null(_store.Load().Language);
        Assert.Equal("de", _main.Settings.SelectedLanguage.Code);
    }

    [Fact]
    public void Die_Sprachwahl_bleibt_neben_anderen_Einstellungen_erhalten()
    {
        SwitchTo("en");
        _main.Settings.NotifyLevel = 2;

        Assert.Equal(new UiSettings(NotifyLevel: 2, Language: "en"), _store.Load());
    }

    [Fact]
    public async Task Meldestufe_und_nicht_gemeldete_wechseln_mit()
    {
        await _main.RefreshAsync();
        var changed = new List<string?>();
        _main.Settings.PropertyChanged += (_, e) => changed.Add(e.PropertyName);
        Assert.Equal("Ab Mittel (Standard)", _main.Settings.NotifyLevelName);
        Assert.Equal("Offen unter der Meldestufe: 6", _main.Overview.Unreported);

        SwitchTo("en");

        Assert.Equal("From Medium (default)", _main.Settings.NotifyLevelName);
        Assert.StartsWith("Alerts from level Medium", _main.Settings.NotifyLevelHint, StringComparison.Ordinal);
        Assert.StartsWith("From Medium (default). ", _main.Settings.NotifyLevelSummary, StringComparison.Ordinal);
        Assert.Contains(nameof(SettingsViewModel.NotifyLevelName), changed);
        Assert.Contains(nameof(SettingsViewModel.NotifyLevelHint), changed);
        Assert.Contains(nameof(SettingsViewModel.NotifyLevelSummary), changed);
        Assert.Equal("Open below the notification level: 6", _main.Overview.Unreported);
        Assert.Equal("Open below the notification level: 1", _main.Alerts.Unreported);
    }
}
