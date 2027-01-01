using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UI.ViewModels;

public sealed record SourceRow(string Name, string State, Health Health);

public sealed record LevelCount(RiskLevel Level, string Name, int Open);

/// <summary>Seite „Übersicht“.</summary>
public sealed partial class OverviewViewModel(TimeProvider time) : ObservableObject
{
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
    public partial string NoNewestText { get; private set; } = "Warnungen noch nicht geladen.";

    public event Action<Guid>? AlertRequested;

    public static string SourceName(GapSource source) => source switch
    {
        GapSource.Process => "Prozesse",
        GapSource.File => "Dateien",
        GapSource.Registry => "Registry",
        GapSource.Network => "Netzwerk",
        GapSource.Modules => "Bibliotheken",
        GapSource.Wmi => "WMI-Abfragen",
        _ => "Paketmitschnitt",
    };

    public void Update(StatusResponse status)
    {
        ArgumentNullException.ThrowIfNull(status);
        HasStatus = true;
        Sources = [.. AllSources.Select(source => status.Sources.FirstOrDefault(entry => entry.Source == source) switch
        {
            null => new SourceRow(SourceName(source), "aus", Health.Off),
            { IsRunning: true } => new SourceRow(SourceName(source), "läuft", Health.Ok),
            _ => new SourceRow(SourceName(source), "ausgefallen", Health.Limited),
        })];
        Levels = [.. Enum.GetValues<RiskLevel>().OrderDescending().Select(level => new LevelCount(
            level, DisplayText.Level(level), status.Alerts.Where(count => count.Level == level).Sum(count => count.Open)))];
        RunningProcesses = Format.Number(status.RunningProcesses);
        Gaps = Format.Number(status.GapsLastDay);
        Storage = $"{DisplayText.Bytes(status.StorageBytes)} von {DisplayText.Bytes(status.StorageLimitBytes)}";
        StoragePercent = status.StorageLimitBytes > 0
            ? Math.Clamp(100.0 * status.StorageBytes / status.StorageLimitBytes, 0, 100)
            : 0;
        Retention = $"{status.RetentionDays} Tage";
        Version = Format.Text(status.ServiceVersion);
        Uptime = Format.Duration(time.GetUtcNow().UtcDateTime - status.StartedUtc);
        Analysis = status.AnalysisEnabled ? "an" : "aus";
        HasAllowedPrograms = status.AllowedPrograms > 0;
        AllowedPrograms = HasAllowedPrograms
            ? $"{Format.Number(status.AllowedPrograms)} Programme sind per Prüfsumme als vertraut eingetragen."
            : "";
    }

    public void SetAlerts(IReadOnlyList<AlertSummary> alerts)
    {
        NoNewestText = "Keine offenen Warnungen.";
        Newest = [.. alerts.Where(alert => alert.AcknowledgedUtc is null)
            .OrderByDescending(alert => alert.LastUtc)
            .Take(NewestAlerts)
            .Select(alert => new AlertItem(alert, time))];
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
