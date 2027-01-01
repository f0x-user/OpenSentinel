using CommunityToolkit.Mvvm.ComponentModel;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

public enum PageKind
{
    Overview,
    Alerts,
    Processes,
    Timeline,
    Settings,
}

/// <summary>Gesamtbild der Überwachung, steuert Farbe und Zeichen der Statuszeile.</summary>
public enum Health
{
    Ok,
    Limited,
    Down,
    /// <summary>Absichtlich ausgeschaltet.</summary>
    Off,
}

public enum TrayState
{
    Ok,
    Alert,
    NoMonitoring,
}

/// <summary>
/// Hauptfenster: Navigation, Verbindungsstand und die regelmäßige Abfrage. Wird nur vom Oberflächen-Thread benutzt.
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(5);

    private readonly ISentinelClient _poll;
    private readonly TimeProvider _time;
    private Task? _refresh;
    private string? _alertsRevision;
    private DateTime? _lastUpdateUtc;
    private int _openSevere;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CurrentPage), nameof(SelectedIndex))]
    public partial PageKind SelectedPage { get; set; }

    [ObservableProperty]
    public partial string StatusTitle { get; private set; } = "Verbindung wird hergestellt";

    [ObservableProperty]
    public partial string StatusDetail { get; private set; } = "";

    [ObservableProperty]
    public partial Health Health { get; private set; } = Health.Down;

    /// <summary>Die angezeigten Daten sind nicht aktuell.</summary>
    [ObservableProperty]
    public partial bool IsStale { get; private set; }

    [ObservableProperty]
    public partial string StaleText { get; private set; } = "";

    [ObservableProperty]
    public partial TrayState TrayState { get; private set; } = TrayState.NoMonitoring;

    public MainViewModel(ISentinelClient poll, ISentinelClient action, TimeProvider time, SettingsViewModel settings)
    {
        _poll = poll;
        _time = time;
        Settings = settings;
        Overview = new OverviewViewModel(time);
        Alerts = new AlertsViewModel(action, time);
        Processes = new ProcessesViewModel(poll, action, time);
        Timeline = new TimelineViewModel(action, time);
        Overview.AlertRequested += ShowAlert;
        Timeline.AlertRequested += ShowAlert;
        Processes.TimelineRequested += ShowInTimeline;
        Alerts.Acknowledged += () =>
        {
            _alertsRevision = null;
            _ = RefreshAsync();
        };
        ShowNotificationState();
    }

    /// <summary>Neuer Stand aller Warnungen.</summary>
    public event Action<IReadOnlyList<AlertSummary>>? AlertsUpdated;

    public OverviewViewModel Overview { get; }

    public AlertsViewModel Alerts { get; }

    public ProcessesViewModel Processes { get; }

    public TimelineViewModel Timeline { get; }

    public SettingsViewModel Settings { get; }

    /// <summary>Ausgeblendet werden keine Prozesse abgefragt.</summary>
    public bool IsWindowVisible { get; set; }

    public object CurrentPage => SelectedPage switch
    {
        PageKind.Alerts => Alerts,
        PageKind.Processes => Processes,
        PageKind.Timeline => Timeline,
        PageKind.Settings => Settings,
        _ => Overview,
    };

    public int SelectedIndex
    {
        get => (int)SelectedPage;
        set
        {
            if (value >= 0)
            {
                SelectedPage = (PageKind)value;
            }
        }
    }

    public TimeSpan NextDelay { get; private set; } = PollInterval;

    public string ToolTip => TrayState == TrayState.Alert
        ? $"OpenSentinel – offene Warnungen ab Hoch: {_openSevere}"
        : $"OpenSentinel – {StatusTitle}";

    public void ShowAlert(Guid id)
    {
        SelectedPage = PageKind.Alerts;
        Alerts.Show(id);
    }

    public void ShowInTimeline(ProcessKey process, string name)
    {
        Timeline.SetProcess(process, name);
        if (SelectedPage == PageKind.Timeline)
        {
            _ = Timeline.SearchAsync();
        }
        else
        {
            SelectedPage = PageKind.Timeline;
        }
    }

    /// <summary>Fragt den Dienst. Läuft schon eine Abfrage, wird auf sie gewartet statt eine zweite zu starten.</summary>
    public Task RefreshAsync() =>
        _refresh is { IsCompleted: false } running ? running : _refresh = PollAsync();

    /// <summary>Fragt bis zum Abbruch regelmäßig.</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await RefreshAsync();
            }
            // Auch ein unerwarteter Fehler darf die Abfrage nicht still beenden; er wird angezeigt.
            catch (Exception exception)
            {
                Fail("Unerwarteter Fehler", ErrorText.For(exception));
            }

            try
            {
                await Task.Delay(NextDelay, _time, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                // Beenden der Anwendung.
                return;
            }
        }
    }

    partial void OnSelectedPageChanged(PageKind value)
    {
        if (value == PageKind.Processes)
        {
            _ = Processes.RefreshAsync();
        }
        else if (value == PageKind.Timeline)
        {
            _ = Timeline.SearchAsync();
        }
    }

    private async Task PollAsync()
    {
        NextDelay = PollInterval;
        Settings.ReadWindowsNotifications();
        ShowNotificationState();
        try
        {
            var status = await _poll.SendAsync<StatusResponse>(new StatusRequest());
            if (status.ProtocolVersion != PipeProtocol.Version)
            {
                NextDelay = RetryInterval;
                Fail(
                    "Dienst und Oberfläche passen nicht zusammen",
                    "Beide müssen aus derselben Version stammen. Bitte gemeinsam aktualisieren.");
                return;
            }

            Apply(status);
            if (status.Monitoring != MonitoringState.Running)
            {
                return;
            }

            if (status.AlertsRevision != _alertsRevision)
            {
                var alerts = await _poll.SendAsync<AlertsResponse>(new AlertsRequest());
                _alertsRevision = alerts.Revision;
                Alerts.SetAlerts(alerts);
                Overview.SetAlerts(alerts.Alerts);
                AlertsUpdated?.Invoke(alerts.Alerts);
            }

            if (IsWindowVisible && SelectedPage == PageKind.Processes)
            {
                await Processes.RefreshAsync();
            }
        }
        catch (ConnectionException exception)
        {
            NextDelay = RetryInterval;
            Fail(ErrorText.Title(exception.Failure), ErrorText.For(exception.Failure));
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            NextDelay = RetryInterval;
            Fail("Stand unbekannt", ErrorText.For(exception));
        }
    }

    private void Apply(StatusResponse status)
    {
        _lastUpdateUtc = _time.GetUtcNow().UtcDateTime;
        IsStale = false;
        StaleText = "";

        var stopped = status.Sources.Where(source => !source.IsRunning).Select(source => OverviewViewModel.SourceName(source.Source)).ToList();
        (Health, StatusTitle, StatusDetail) = status.Monitoring switch
        {
            MonitoringState.Starting => (Health.Down, "Überwachung startet", "Der Dienst bereitet die Überwachung vor."),
            MonitoringState.Unavailable => (Health.Down, "Es wird nicht überwacht",
                "Dem Dienst fehlen Rechte oder Speicher. Einzelheiten stehen in seinem Protokoll."),
            _ when status.Sources.All(source => !source.IsRunning) => (Health.Down, "Es wird nicht überwacht",
                "Keine Überwachung läuft."),
            _ when stopped.Count > 0 => (Health.Limited, "Überwachung eingeschränkt", $"Ausgefallen: {string.Join(", ", stopped)}."),
            _ => (Health.Ok, "Überwachung läuft", ""),
        };

        Overview.Update(status);
        Settings.SetServiceStatus(status);
        _openSevere = status.Alerts.Where(count => count.Level >= RiskLevel.High).Sum(count => count.Open);
        TrayState = Health == Health.Down ? TrayState.NoMonitoring : _openSevere > 0 ? TrayState.Alert : TrayState.Ok;
        OnPropertyChanged(nameof(ToolTip));
    }

    private void ShowNotificationState() => Overview.NotificationsDisabled = Settings.NotificationsDisabled;

    private void Fail(string title, string detail)
    {
        Settings.SetServiceStatus(null);
        Health = Health.Down;
        StatusTitle = title;
        StatusDetail = detail;
        TrayState = TrayState.NoMonitoring;
        if (_lastUpdateUtc is { } last)
        {
            IsStale = true;
            StaleText = $"Die Anzeige ist veraltet. Letzter Stand: {Format.Time(last, _time)}";
        }

        OnPropertyChanged(nameof(ToolTip));
    }
}
