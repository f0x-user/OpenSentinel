using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public sealed class MainViewModelTests : IDisposable
{
    private readonly TempDirectory _directory = new();
    private readonly FixedTime _time = new();
    private readonly FakeClient _poll = new();
    private readonly FakeClient _action = new();
    private readonly FakeWindowsNotifications _notifications = new();
    private readonly MainViewModel _main;

    public MainViewModelTests() => _main = new MainViewModel(
        _poll, _action, _time,
        new SettingsViewModel(new UiSettingsStore(_directory.File("ui.json")), new FakeAutostart(), _notifications));

    public void Dispose() => _directory.Dispose();

    private void Fail(Exception exception) => _poll.Answer = (_, _) => Task.FromException<PipeResponse>(exception);

    private void Answer(StatusResponse status) => _poll.Answer = (request, _) => Task.FromResult(
        request is StatusRequest ? status : SampleData.Answer(request));

    [Fact]
    public async Task Zeigt_laufende_Ueberwachung_und_Uebersicht()
    {
        await _main.RefreshAsync();

        Assert.Equal((Health.Ok, "Überwachung läuft"), (_main.Health, _main.StatusTitle));
        Assert.Equal(TrayState.Alert, _main.TrayState);
        Assert.Contains("ab Hoch: 2", _main.ToolTip, StringComparison.Ordinal);
        Assert.Equal(MainViewModel.PollInterval, _main.NextDelay);
        var overview = _main.Overview;
        Assert.Equal(["läuft", "läuft", "läuft", "läuft", "läuft", "läuft", "aus"], overview.Sources.Select(source => source.State));
        Assert.Equal((RiskLevel.Critical, 1), (overview.Levels[0].Level, overview.Levels[0].Open));
        Assert.Equal("312 MB von 2 GB", overview.Storage);
        Assert.Equal("1 T. 2 Std.", overview.Uptime);
        Assert.True(overview.HasAllowedPrograms);
        // Die bestätigte Warnung fehlt.
        Assert.Equal(4, overview.Newest.Count);
        Assert.Equal(RiskLevel.Critical, overview.Newest[0].Level);
    }

    [Fact]
    public async Task Ungeladene_Warnungen_heissen_nicht_keine()
    {
        Fail(new ConnectionException(ConnectionFailure.NotRunning));
        await _main.RefreshAsync();
        Assert.Contains("noch nicht geladen", _main.Overview.NoNewestText, StringComparison.Ordinal);

        _poll.Answer = (request, _) => Task.FromResult<PipeResponse>(
            request is StatusRequest ? SampleData.Status() : new AlertsResponse("1", [], false));
        await _main.RefreshAsync();

        Assert.Equal("Keine offenen Warnungen ab Stufe Niedrig.", _main.Overview.NoNewestText);
        Assert.True(_main.Overview.HasNoNewest);
    }

    [Fact]
    public async Task Neueste_offene_zeigen_erst_ab_Niedrig()
    {
        _poll.Answer = (request, _) => Task.FromResult<PipeResponse>(request is StatusRequest
            ? SampleData.Status()
            : new AlertsResponse("1", [SampleData.Alert(1, RiskLevel.Information), SampleData.Alert(9, RiskLevel.Low)], false));

        await _main.RefreshAsync();

        Assert.Equal(RiskLevel.Low, Assert.Single(_main.Overview.Newest).Level);
        // Der Zähler je Stufe und die Warnungsliste behalten Information.
        Assert.Equal(4, _main.Overview.Levels.Single(level => level.Level == RiskLevel.Information).Open);
        Assert.Equal(2, _main.Alerts.Items.Count);
        Assert.Null(_main.Alerts.SelectedFilter.Level);
        Assert.Contains(_main.Alerts.Filters, filter => filter.Level == RiskLevel.Information);
        Assert.Contains(_main.Alerts.Filters, filter => filter.Level == RiskLevel.Low);
    }

    // Offen in SampleData.Status(): Information 4, Niedrig 2, Mittel 1, Hoch 1, Kritisch 1.
    [Theory]
    [InlineData(1, 8, 3)]
    [InlineData(2, 7, 2)]
    [InlineData(3, 6, 1)]
    [InlineData(4, 4, 0)]
    [InlineData(5, 0, 0)]
    public async Task Nicht_gemeldete_folgen_sofort_der_Meldestufe(int level, int overview, int alerts)
    {
        await _main.RefreshAsync();
        var requests = _poll.Requests.Count;

        _main.Settings.NotifyLevel = level;

        Assert.Equal(requests, _poll.Requests.Count);
        Assert.Equal(Line(overview), _main.Overview.Unreported);
        Assert.Equal(overview > 0, _main.Overview.HasUnreported);
        // Geladen ist je Stufe eine Warnung; die der Stufe Information ist bestätigt.
        Assert.Equal(Line(alerts), _main.Alerts.Unreported);
        Assert.Equal(alerts > 0, _main.Alerts.HasUnreported);

        static string Line(int count) => count == 0 ? "" : $"Offen unter der Meldestufe: {count}";
    }

    [Fact]
    public void Ohne_geladenen_Stand_wird_nichts_gezaehlt()
    {
        _main.Settings.NotifyLevel = 1;

        Assert.False(_main.Overview.HasUnreported);
        Assert.False(_main.Alerts.HasUnreported);
    }

    [Theory]
    [InlineData(1, "offene kritische Warnungen: 1")]
    [InlineData(2, "ab Hoch: 2")]
    [InlineData(5, "ab Hoch: 2")]
    public async Task Symbol_zeigt_nur_was_die_Meldestufe_meldet(int level, string toolTip)
    {
        await _main.RefreshAsync();
        var changed = new List<string?>();
        _main.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        _main.Settings.NotifyLevel = level;

        Assert.Equal(TrayState.Alert, _main.TrayState);
        Assert.Contains(toolTip, _main.ToolTip, StringComparison.Ordinal);
        Assert.Contains(nameof(MainViewModel.ToolTip), changed);
    }

    [Fact]
    public async Task Auf_Nur_Kritisch_warnt_Hoch_allein_nicht()
    {
        var status = SampleData.Status() with { Alerts = [new(RiskLevel.High, 3, 3)] };
        Answer(status);
        await _main.RefreshAsync();
        Assert.Equal(TrayState.Alert, _main.TrayState);

        _main.Settings.NotifyLevel = 1;
        Assert.Equal(TrayState.Ok, _main.TrayState);
        Assert.Equal("Offen unter der Meldestufe: 3", _main.Overview.Unreported);

        _main.Settings.NotifyLevel = 3;
        Assert.Equal(TrayState.Alert, _main.TrayState);
    }

    [Fact]
    public async Task Ohne_Verbindung_aendert_die_Meldestufe_das_Symbol_nicht()
    {
        await _main.RefreshAsync();
        Fail(new ConnectionException(ConnectionFailure.Broken));
        await _main.RefreshAsync();

        _main.Settings.NotifyLevel = 1;

        Assert.Equal(TrayState.NoMonitoring, _main.TrayState);
    }

    [Fact]
    public async Task Ausgefallene_Quelle_heisst_eingeschraenkt()
    {
        Answer(SampleData.Status(openHigh: 0, sources: [new(GapSource.Process, true), new(GapSource.File, false)]));

        await _main.RefreshAsync();

        Assert.Equal((Health.Limited, "Überwachung eingeschränkt"), (_main.Health, _main.StatusTitle));
        Assert.Contains("Dateien", _main.StatusDetail, StringComparison.Ordinal);
        Assert.Equal(TrayState.Ok, _main.TrayState);
        Assert.Equal("ausgefallen", _main.Overview.Sources[1].State);
    }

    [Theory]
    [InlineData(MonitoringState.Starting, "Überwachung startet")]
    [InlineData(MonitoringState.Unavailable, "Es wird nicht überwacht")]
    [InlineData(MonitoringState.Running, "Es wird nicht überwacht")]
    public async Task Ohne_Ueberwachung_wird_das_deutlich(MonitoringState state, string title)
    {
        Answer(SampleData.Status(state, sources: []));

        await _main.RefreshAsync();

        Assert.Equal((Health.Down, title, TrayState.NoMonitoring), (_main.Health, _main.StatusTitle, _main.TrayState));
        Assert.Equal(state == MonitoringState.Running ? 1 : 0, _poll.Count<AlertsRequest>());
    }

    [Theory]
    [InlineData(ConnectionFailure.NotRunning, "AllowedUserSid")]
    [InlineData(ConnectionFailure.AccessDenied, "nicht eingetragen")]
    [InlineData(ConnectionFailure.UntrustedServer, "gibt sich als OpenSentinel-Dienst aus")]
    [InlineData(ConnectionFailure.Broken, "abgebrochen")]
    public async Task Jeder_Verbindungsfehler_hat_einen_Text_mit_Abhilfe(ConnectionFailure failure, string expected)
    {
        Fail(new ConnectionException(failure));

        await _main.RefreshAsync();

        Assert.Contains(expected, _main.StatusDetail, StringComparison.Ordinal);
        Assert.Equal((Health.Down, TrayState.NoMonitoring), (_main.Health, _main.TrayState));
        Assert.Equal(MainViewModel.RetryInterval, _main.NextDelay);
        // Ohne früheren Stand ist nichts veraltet.
        Assert.False(_main.IsStale);
    }

    [Theory]
    [InlineData(PipeError.NoData, "noch keine Daten")]
    [InlineData(PipeError.Timeout, "eingrenzen")]
    [InlineData(PipeError.NotFound, "nicht mehr vorhanden")]
    [InlineData(PipeError.TooLarge, "zu groß")]
    [InlineData(PipeError.Internal, "Fehler aufgetreten")]
    public async Task Fehlerantworten_werden_zu_Text(PipeError error, string expected)
    {
        Fail(new RequestException(error));

        await _main.RefreshAsync();

        Assert.Contains(expected, _main.StatusDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ueberschrittene_Antwortzeit_gilt_als_Abbruch()
    {
        Fail(new OperationCanceledException());

        await _main.RefreshAsync();

        Assert.Contains("abgebrochen", _main.StatusDetail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Alte_Daten_bleiben_als_veraltet_und_die_Verbindung_kommt_wieder()
    {
        await _main.RefreshAsync();
        Fail(new ConnectionException(ConnectionFailure.Broken));
        _time.Now = _time.Now.AddMinutes(5);

        await _main.RefreshAsync();

        Assert.True(_main.IsStale);
        // Zeit des letzten Stands in Ortszeit (UTC+2).
        Assert.Contains("31.12.2026 14:00:00", _main.StaleText, StringComparison.Ordinal);
        Assert.Equal(5, _main.Alerts.Items.Count);
        Assert.NotEmpty(_main.Overview.Sources);

        Answer(SampleData.Status());
        await _main.RefreshAsync();

        Assert.False(_main.IsStale);
        Assert.Equal(Health.Ok, _main.Health);
    }

    [Fact]
    public async Task Andere_Protokollversion_wird_gemeldet()
    {
        Answer(SampleData.Status() with { ProtocolVersion = PipeProtocol.Version + 1 });

        await _main.RefreshAsync();

        Assert.Equal("Dienst und Oberfläche passen nicht zusammen", _main.StatusTitle);
        Assert.Equal(0, _poll.Count<AlertsRequest>());
    }

    [Fact]
    public async Task Warnungen_nur_bei_neuem_Stand_laden()
    {
        var updates = 0;
        _main.AlertsUpdated += _ => updates++;

        await _main.RefreshAsync();
        await _main.RefreshAsync();
        Assert.Equal((1, 1), (_poll.Count<AlertsRequest>(), updates));

        _poll.Answer = (request, _) => Task.FromResult<PipeResponse>(request is StatusRequest
            ? SampleData.Status(revision: "2")
            : new AlertsResponse("2", [], false));
        await _main.RefreshAsync();

        Assert.Equal((2, 2), (_poll.Count<AlertsRequest>(), updates));
    }

    [Fact]
    public async Task Bestaetigen_laedt_die_Liste_neu()
    {
        await _main.RefreshAsync();
        _main.ShowAlert(SampleData.Alert(1, RiskLevel.Critical).Id);

        await _main.Alerts.AcknowledgeCommand.ExecuteAsync(null);

        Assert.Equal(2, _poll.Count<AlertsRequest>());
    }

    [Fact]
    public async Task Nie_zwei_gleiche_Abfragen_gleichzeitig()
    {
        var answer = new TaskCompletionSource<PipeResponse>();
        _poll.Answer = (_, _) => answer.Task;

        var first = _main.RefreshAsync();
        var second = _main.RefreshAsync();

        Assert.Same(first, second);
        Assert.Equal(1, _poll.Count<StatusRequest>());
        answer.SetResult(SampleData.Status(MonitoringState.Starting));
        await first;
    }

    [Fact]
    public async Task Prozesse_nur_bei_sichtbarer_Seite_abfragen()
    {
        await _main.RefreshAsync();
        _main.SelectedPage = PageKind.Processes;
        var before = _poll.Count<ProcessesRequest>();

        await _main.RefreshAsync();
        Assert.Equal(before, _poll.Count<ProcessesRequest>());

        _main.IsWindowVisible = true;
        await _main.RefreshAsync();
        Assert.Equal(before + 1, _poll.Count<ProcessesRequest>());

        _main.SelectedPage = PageKind.Overview;
        await _main.RefreshAsync();
        Assert.Equal(before + 1, _poll.Count<ProcessesRequest>());
    }

    [Fact]
    public async Task Die_Schleife_ueberlebt_unerwartete_Fehler_und_endet_beim_Abbruch()
    {
        Fail(new ArgumentException("x"));
        using var stop = new CancellationTokenSource();

        var loop = _main.RunAsync(stop.Token);

        Assert.False(loop.IsCompleted);
        Assert.Equal("Unerwarteter Fehler", _main.StatusTitle);
        await stop.CancelAsync();
        await loop;
    }

    [Fact]
    public async Task Ausgeschaltete_Benachrichtigungen_werden_auch_ohne_Verbindung_nachgelesen()
    {
        Fail(new ConnectionException(ConnectionFailure.NotRunning));
        await _main.RefreshAsync();
        Assert.False(_main.Overview.NotificationsDisabled);

        _notifications.Disabled = true;
        await _main.RefreshAsync();

        Assert.False(_main.Overview.HasStatus);
        Assert.True(_main.Overview.NotificationsDisabled);
        Assert.True(_main.Settings.NotificationsDisabled);

        _notifications.Disabled = false;
        await _main.RefreshAsync();

        Assert.False(_main.Overview.NotificationsDisabled);
        Assert.False(_main.Settings.NotificationsDisabled);
    }

    [Theory]
    [InlineData(false, "aus")]
    [InlineData(true, "an")]
    public async Task Option_des_Dienstes_wird_angezeigt_und_ohne_Verbindung_unbekannt(bool value, string expected)
    {
        Assert.Equal("unbekannt", _main.Settings.ReportSignedSystemProfiling);
        Answer(SampleData.Status(reportSigned: value));

        await _main.RefreshAsync();
        Assert.Equal(expected, _main.Settings.ReportSignedSystemProfiling);

        Fail(new ConnectionException(ConnectionFailure.Broken));
        await _main.RefreshAsync();
        Assert.Equal("unbekannt", _main.Settings.ReportSignedSystemProfiling);
    }

    [Fact]
    public void Navigation_und_Spruenge()
    {
        _main.SelectedIndex = 3;
        Assert.Same(_main.Timeline, _main.CurrentPage);
        Assert.Equal(1, _action.Count<TimelineRequest>());

        _main.ShowInTimeline(SampleData.Key(4001), "a.exe");
        Assert.Equal(SampleData.Key(4001), ((TimelineRequest)_action.Requests[^1]).Process);

        _main.ShowAlert(SampleData.Alert(1, RiskLevel.Critical).Id);
        Assert.Same(_main.Alerts, _main.CurrentPage);
        Assert.True(_main.Alerts.HasDetail);

        _main.SelectedIndex = -1;
        Assert.Equal(PageKind.Alerts, _main.SelectedPage);
    }
}
