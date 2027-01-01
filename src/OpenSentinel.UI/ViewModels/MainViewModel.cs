using CommunityToolkit.Mvvm.ComponentModel;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Export;
using OpenSentinel.UI.Localization;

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
    private IReadOnlyList<AlertCount> _alertCounts = [];
    private Func<(string Title, string Detail)> _statusText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CurrentPage), nameof(SelectedIndex))]
    public partial PageKind SelectedPage { get; set; }

    [ObservableProperty]
    public partial string StatusTitle { get; private set; } = "";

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

    public MainViewModel(
        ISentinelClient poll, ISentinelClient action, TimeProvider time, SettingsViewModel settings, IExportShell? shell = null)
    {
        _poll = poll;
        _time = time;
        Settings = settings;
        Text = settings.Text;
        Export = new ExportViewModel(shell ?? new ExportShell(), time, Text);
        settings.Export = Export;
        Overview = new OverviewViewModel(time, Text);
        Alerts = new AlertsViewModel(action, time, Text) { Export = Export };
        Processes = new ProcessesViewModel(poll, action, time, Text) { Export = Export };
        Timeline = new TimelineViewModel(action, time, Text);
        _statusText = () => (Text["Main.Connecting"], "");
        ShowStatus();
        Text.Changed += Relocalize;
        Overview.AlertRequested += ShowAlert;
        Timeline.AlertRequested += ShowAlert;
        Processes.TimelineRequested += ShowInTimeline;
        Alerts.Acknowledged += () =>
        {
            _alertsRevision = null;
            _ = RefreshAsync();
        };
        ShowNotificationState();
        Settings.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(SettingsViewModel.NotifyLevel))
            {
                ShowNotifyLevel();
            }
        };
        ShowNotifyLevel();
    }

    /// <summary>Neuer Stand aller Warnungen.</summary>
    public event Action<IReadOnlyList<AlertSummary>>? AlertsUpdated;

    public OverviewViewModel Overview { get; }

    public AlertsViewModel Alerts { get; }

    public ProcessesViewModel Processes { get; }

    public TimelineViewModel Timeline { get; }

    public SettingsViewModel Settings { get; }

    public ExportViewModel Export { get; }

    internal Localizer Text { get; }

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
        ? Text.Format(TrayLevel == RiskLevel.Critical ? "Main.ToolTipCritical" : "Main.ToolTipAlerts", _openSevere)
        : Text.Format("Main.ToolTip", StatusTitle);

    // Das Symbol warnt ab Hoch, aber nie vor etwas, das die Meldestufe nicht meldet.
    private RiskLevel TrayLevel => Settings.MinimumLevel > RiskLevel.High ? Settings.MinimumLevel : RiskLevel.High;

    public void ShowAlert(Guid id)
    {
        SelectedPage = PageKind.Alerts;
        Alerts.Show(id);
    }

    public void ShowInTimeline(ProcessKey process, string? imagePath)
    {
        Timeline.SetProcess(process, imagePath);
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
                Fail("Main.Unexpected", ErrorText.For(exception));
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
                Fail("Main.MismatchTitle", "Main.MismatchDetail");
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
            Fail("Main.Unknown", ErrorText.For(exception));
        }
    }

    private void Apply(StatusResponse status)
    {
        _lastUpdateUtc = _time.GetUtcNow().UtcDateTime;
        IsStale = false;

        var stopped = status.Sources.Where(source => !source.IsRunning).Select(source => source.Source).ToList();
        var state = status.Monitoring;
        var none = status.Sources.All(source => !source.IsRunning);
        Health = state is MonitoringState.Starting or MonitoringState.Unavailable || none ? Health.Down
            : stopped.Count > 0 ? Health.Limited
            : Health.Ok;
        _statusText = () => state switch
        {
            MonitoringState.Starting => (Text["Main.Starting"], Text["Main.StartingDetail"]),
            MonitoringState.Unavailable => (Text["Main.NotMonitoring"], Text["Main.UnavailableDetail"]),
            _ when none => (Text["Main.NotMonitoring"], Text["Main.NoSourceDetail"]),
            _ when stopped.Count > 0 => (Text["Main.Limited"],
                Text.Format("Main.Stopped", string.Join(", ", stopped.Select(source => OverviewViewModel.SourceName(source, Text))))),
            _ => (Text["Main.Running"], ""),
        };
        ShowStatus();

        Overview.Update(status);
        Export.SetService(status.ServicePath);
        Settings.SetServiceStatus(status);
        _alertCounts = status.Alerts;
        ShowTray();
    }

    private void ShowTray()
    {
        _openSevere = _alertCounts.Where(count => count.Level >= TrayLevel).Sum(count => count.Open);
        TrayState = Health == Health.Down ? TrayState.NoMonitoring : _openSevere > 0 ? TrayState.Alert : TrayState.Ok;
        OnPropertyChanged(nameof(ToolTip));
    }

    private void ShowStatus()
    {
        (StatusTitle, StatusDetail) = _statusText();
        StaleText = IsStale && _lastUpdateUtc is { } last ? Text.Format("Main.Stale", Format.Time(last, _time, Text)) : "";
    }

    // Nur neu anzeigen: kein Abruf und keine erneute Meldung vorhandener Warnungen.
    private void Relocalize()
    {
        ShowStatus();
        Overview.Relocalize();
        Alerts.Relocalize();
        Processes.Relocalize();
        Timeline.Relocalize();
        Settings.Relocalize();
        Export.Relocalize();
        OnPropertyChanged(nameof(ToolTip));
    }

    private void ShowNotificationState() => Overview.NotificationsDisabled = Settings.NotificationsDisabled;

    private void ShowNotifyLevel()
    {
        Overview.MinimumLevel = Alerts.MinimumLevel = Settings.MinimumLevel;
        ShowTray();
    }

    private void Fail(string titleKey, string detailKey)
    {
        Settings.SetServiceStatus(null);
        Export.SetService(null);
        Health = Health.Down;
        _statusText = () => (Text[titleKey], Text[detailKey]);
        IsStale = _lastUpdateUtc is not null;
        ShowStatus();
        TrayState = TrayState.NoMonitoring;

        OnPropertyChanged(nameof(ToolTip));
    }
}
