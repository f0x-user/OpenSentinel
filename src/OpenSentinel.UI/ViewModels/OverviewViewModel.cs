using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

public sealed record SourceRow(string Name, string State, Health Health);

public sealed record LevelCount(RiskLevel Level, string Name, int Open);

/// <summary>Seite „Übersicht“.</summary>
public sealed partial class OverviewViewModel : ObservableObject
{
    private readonly TimeProvider time;
    private readonly Localizer text;
    private StatusResponse? _status;
    private IReadOnlyList<AlertSummary>? _alerts;
    private const int NewestAlerts = 5;

    private static readonly GapSource[] AllSources =
        [GapSource.Process, GapSource.File, GapSource.Registry, GapSource.Network, GapSource.Modules, GapSource.Wmi, GapSource.Packets];

    [ObservableProperty]
    public partial bool HasStatus { get; private set; }

    /// <summary>Gilt auch ohne Verbindung zum Dienst.</summary>
    [ObservableProperty]
    public partial bool NotificationsDisabled { get; set; }

    [ObservableProperty]
    public partial IReadOnlyList<SourceRow> Sources { get; private set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<LevelCount> Levels { get; private set; } = [];

    [ObservableProperty]
    public partial string RunningProcesses { get; private set; } = "";

    [ObservableProperty]
    public partial string Gaps { get; private set; } = "";

    [ObservableProperty]
    public partial string Storage { get; private set; } = "";

    /// <summary>Anteil der Speichergrenze, 0 bis 100.</summary>
    [ObservableProperty]
    public partial double StoragePercent { get; private set; }

    [ObservableProperty]
    public partial string Retention { get; private set; } = "";

    [ObservableProperty]
    public partial string Version { get; private set; } = "";

    [ObservableProperty]
    public partial string Uptime { get; private set; } = "";

    [ObservableProperty]
    public partial string Analysis { get; private set; } = "";

    [ObservableProperty]
    public partial string AllowedPrograms { get; private set; } = "";

    [ObservableProperty]
    public partial bool HasAllowedPrograms { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNoNewest))]
    public partial IReadOnlyList<AlertItem> Newest { get; private set; } = [];

    public bool HasNoNewest => Newest.Count == 0;

    /// <summary>Ohne geladene Warnungen darf nicht „keine“ dastehen.</summary>
    [ObservableProperty]
    public partial string NoNewestText { get; private set; } = "";

    /// <summary>Die Meldestufe; offene Warnungen darunter werden nur gezählt.</summary>
    [ObservableProperty]
    public partial RiskLevel MinimumLevel { get; set; }

    /// <summary>Leer, wenn keine offene Warnung unter der Meldestufe liegt.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUnreported))]
    public partial string Unreported { get; private set; } = "";

    public bool HasUnreported => Unreported.Length > 0;

    public OverviewViewModel(TimeProvider time, Localizer? text = null)
    {
        this.time = time;
        this.text = text ?? new Localizer();
        NoNewestText = this.text["Overview.NotLoaded"];
        MinimumLevel = RiskLevel.Medium;
    }

    public event Action<Guid>? AlertRequested;

    public static string SourceName(GapSource source, Localizer text) => text[$"source.{source}"];

    /// <summary>Bildet alles Angezeigte in der neuen Sprache neu.</summary>
    public void Relocalize()
    {
        NoNewestText = text["Overview.NotLoaded"];
        if (_status is not null)
        {
            Update(_status);
        }

        if (_alerts is not null)
        {
            SetAlerts(_alerts);
        }
    }

    public void Update(StatusResponse status)
    {
        ArgumentNullException.ThrowIfNull(status);
        _status = status;
        HasStatus = true;
        Sources = [.. AllSources.Select(source => status.Sources.FirstOrDefault(entry => entry.Source == source) switch
        {
            null => new SourceRow(SourceName(source, text), text["Overview.SourceOff"], Health.Off),
            { IsRunning: true } => new SourceRow(SourceName(source, text), text["Overview.SourceRunning"], Health.Ok),
            _ => new SourceRow(SourceName(source, text), text["Overview.SourceFailed"], Health.Limited),
        })];
        Levels = [.. Enum.GetValues<RiskLevel>().OrderDescending().Select(level => new LevelCount(
            level, DisplayText.Level(level, text.Culture), status.Alerts.Where(count => count.Level == level).Sum(count => count.Open)))];
        RunningProcesses = Format.Number(status.RunningProcesses, text);
        Gaps = Format.Number(status.GapsLastDay, text);
        Storage = text.Format("Overview.StorageOf", Format.Bytes(status.StorageBytes, text), Format.Bytes(status.StorageLimitBytes, text));
        StoragePercent = status.StorageLimitBytes > 0
            ? Math.Clamp(100.0 * status.StorageBytes / status.StorageLimitBytes, 0, 100)
            : 0;
        Retention = text.Format("Overview.Days", status.RetentionDays);
        Version = Format.Text(status.ServiceVersion);
        Uptime = Format.Duration(time.GetUtcNow().UtcDateTime - status.StartedUtc, text);
        Analysis = text[status.AnalysisEnabled ? "Common.On" : "Common.Off"];
        HasAllowedPrograms = status.AllowedPrograms > 0;
        AllowedPrograms = HasAllowedPrograms
            ? text.Format("Overview.AllowedPrograms", Format.Number(status.AllowedPrograms, text))
            : "";
        ShowUnreported();
    }

    partial void OnMinimumLevelChanged(RiskLevel value) => ShowUnreported();

    private void ShowUnreported()
    {
        var count = _status?.Alerts.Where(entry => entry.Level < MinimumLevel).Sum(entry => entry.Open) ?? 0;
        Unreported = count > 0 ? text.Format("Common.Unreported", Format.Number(count, text)) : "";
    }

    public void SetAlerts(IReadOnlyList<AlertSummary> alerts)
    {
        _alerts = alerts;
        NoNewestText = text["Overview.NoOpenAlerts"];
        // Information gibt es je Programm einmal und würde alles andere verdrängen.
        Newest = [.. alerts.Where(alert => alert.AcknowledgedUtc is null && alert.Level >= RiskLevel.Low)
            .OrderByDescending(alert => alert.LastUtc)
            .Take(NewestAlerts)
            .Select(alert => new AlertItem(alert, time, text))];
    }

    [RelayCommand]
    private void Open(AlertItem? item)
    {
        if (item is not null)
        {
            AlertRequested?.Invoke(item.Summary.Id);
        }
    }
}
