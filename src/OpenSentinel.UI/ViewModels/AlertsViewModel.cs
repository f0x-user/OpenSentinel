using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Eine Zeile der Warnungsliste.</summary>
public sealed class AlertItem(AlertSummary summary, TimeProvider time)
{
    public AlertSummary Summary { get; } = summary;

    public RiskLevel Level => Summary.Level;

    public string LevelText => DisplayText.Level(Summary.Level);

    public string Time { get; } = Format.Time(summary.LastUtc, time);

    public string Title { get; } = Format.Text(summary.Title);

    public string Program { get; } = Format.Program(summary.Program);

    public string ProgramPath { get; } = Format.Text(summary.Program);

    public string Status => Summary.AcknowledgedUtc is null ? "offen" : "bestätigt";

    public override string ToString() => $"{LevelText}, {Time}, {Title}, {Program}, {Status}";
}

public sealed record LevelFilter(RiskLevel? Level, string Name)
{
    public override string ToString() => Name;
}

public sealed record StepView(
    string Time, string Kind, string Text, string Program, string FilesLabel, string Files, string Target, string Bytes);

public sealed record AlertDetail(
    Guid Id,
    RiskLevel Level,
    string Title,
    string LevelText,
    string Certainty,
    string Program,
    string Period,
    string Reason,
    IReadOnlyList<StepView> Steps,
    IReadOnlyList<string> Caveats,
    bool IsAcknowledged,
    string Status)
{
    public bool HasCaveats => Caveats.Count > 0;

    public static AlertDetail From(AlertDetailsResponse response, TimeProvider time)
    {
        var alert = response.Alert;
        return new AlertDetail(
            alert.Id,
            alert.Level,
            Format.Text(alert.Title),
            DisplayText.Level(alert.Level),
            DisplayText.Certainty(alert.Confidence),
            $"{Format.Text(alert.Program)} (PID {alert.Process.ProcessId})",
            $"{Format.Time(alert.FirstUtc, time)} bis {Format.Time(alert.LastUtc, time)}"
                + (alert.Occurrences > 1 ? $" ({alert.Occurrences} Wiederholungen)" : ""),
            Format.Text(alert.Reason),
            [.. alert.Steps.Select(step => Step(step, time))],
            [.. alert.Caveats.Select(Format.Text)],
            response.AcknowledgedUtc is not null,
            response.AcknowledgedUtc is { } seen ? $"Als gesehen bestätigt am {Format.Time(seen, time)}" : "Offen");
    }

    private static StepView Step(AlertStep step, TimeProvider time)
    {
        // Beim Auslesen von Computerdaten sind es Schlüssel, Abfragen und Programme.
        var sources = step.Indicator == IndicatorKind.SystemProfiling;
        var files = string.Join('\n', step.Files.Select(Format.Text));
        if (step.FileCount > step.Files.Count && step.Files.Count > 0)
        {
            files += $"\n(insgesamt {Format.Number(step.FileCount)}{(sources ? "" : " Dateien")})";
        }

        return new StepView(
            Format.Time(step.TimeUtc, time),
            DisplayText.Statement(step.Kind),
            Format.Text(step.Text),
            Format.Text(step.Program) + (step.Process is { } key ? $" (PID {key.ProcessId})" : ""),
            sources ? "Fundstellen" : "Dateien",
            files,
            Format.Text(step.Target),
            step.Bytes is { } bytes ? $"{DisplayText.Bytes(bytes)} ({Format.Number(bytes)} Bytes)" : "");
    }
}

/// <summary>Seite „Warnungen“.</summary>
public sealed partial class AlertsViewModel(ISentinelClient client, TimeProvider time) : ObservableObject
{
    private IReadOnlyList<AlertItem> _all = [];
    private Guid? _selectedId;
    private int _load;
    private bool _filling;

    [ObservableProperty]
    public partial AlertItem? Selected { get; set; }

    [ObservableProperty]
    public partial LevelFilter SelectedFilter { get; set; } = Filters[0];

    [ObservableProperty]
    public partial bool OnlyOpen { get; set; }

    [ObservableProperty]
    public partial string SearchText { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetail), nameof(HasNoDetail))]
    [NotifyCanExecuteChangedFor(nameof(AcknowledgeCommand))]
    public partial AlertDetail? Detail { get; private set; }

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    [ObservableProperty]
    public partial string Summary { get; private set; } = "Noch keine Warnungen geladen.";

    public static IReadOnlyList<LevelFilter> Filters { get; } =
    [
        new(null, "Alle Stufen"),
        .. Enum.GetValues<RiskLevel>().OrderDescending().Select(level => new LevelFilter(level, DisplayText.Level(level))),
    ];

    public ObservableCollection<AlertItem> Items { get; } = [];

    public bool HasDetail => Detail is not null;

    public bool HasNoDetail => Detail is null;

    /// <summary>Eine Bestätigung wurde angenommen oder abgelehnt; der Stand muss neu geladen werden.</summary>
    public event Action? Acknowledged;

    public void SetAlerts(AlertsResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        var before = _all.FirstOrDefault(item => item.Summary.Id == _selectedId)?.Summary;
        _all = [.. response.Alerts.Select(alert => new AlertItem(alert, time))];
        Summary = response.IsTruncated
            ? $"{Format.Number(_all.Count)} Warnungen geladen; ältere sind nicht enthalten."
            : $"{Format.Number(_all.Count)} Warnungen";
        Fill();

        var after = _all.FirstOrDefault(item => item.Summary.Id == _selectedId)?.Summary;
        if (after is not null && after != before)
        {
            _ = LoadAsync(after.Id);
        }
    }

    /// <summary>Öffnet eine Warnung, auch wenn ein Filter sie verbergen würde.</summary>
    public void Show(Guid id)
    {
        SelectedFilter = Filters[0];
        OnlyOpen = false;
        SearchText = "";
        _selectedId = id;
        Fill();
        _ = LoadAsync(id);
    }

    partial void OnSelectedChanged(AlertItem? value)
    {
        // Beim Neuaufbau der Liste meldet sie selbst eine leere Auswahl.
        if (!_filling && value is not null && value.Summary.Id != _selectedId)
        {
            _selectedId = value.Summary.Id;
            _ = LoadAsync(value.Summary.Id);
        }
    }

    partial void OnSelectedFilterChanged(LevelFilter value) => Fill();

    partial void OnOnlyOpenChanged(bool value) => Fill();

    partial void OnSearchTextChanged(string value) => Fill();

    private void Fill()
    {
        _filling = true;
        try
        {
            Items.Clear();
            foreach (var item in _all.Where(Matches))
            {
                Items.Add(item);
            }

            Selected = Items.FirstOrDefault(item => item.Summary.Id == _selectedId);
        }
        finally
        {
            _filling = false;
        }
    }

    private bool Matches(AlertItem item)
    {
        var search = SearchText.Trim();
        return (SelectedFilter.Level is not { } level || item.Level == level)
            && (!OnlyOpen || item.Summary.AcknowledgedUtc is null)
            && (search.Length == 0
                || item.Title.Contains(search, StringComparison.CurrentCultureIgnoreCase)
                || item.ProgramPath.Contains(search, StringComparison.CurrentCultureIgnoreCase)
                || Format.Text(item.Summary.Reason).Contains(search, StringComparison.CurrentCultureIgnoreCase));
    }

    private async Task LoadAsync(Guid id, string message = "")
    {
        var load = ++_load;
        Message = message;
        if (Detail?.Id != id)
        {
            Detail = null;
        }

        try
        {
            var response = await client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(id));
            if (load == _load)
            {
                Detail = AlertDetail.From(response, time);
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            if (load == _load)
            {
                Message = ErrorText.For(exception);
            }
        }
    }

    private bool CanAcknowledge() => Detail is { IsAcknowledged: false };

    [RelayCommand(CanExecute = nameof(CanAcknowledge))]
    private async Task AcknowledgeAsync()
    {
        if (Detail is not { } detail)
        {
            return;
        }

        try
        {
            // Die angezeigte Stufe: Ist die Warnung inzwischen höher, lehnt der Dienst ab.
            var response = await client.SendAsync<AcknowledgeResponse>(new AcknowledgeRequest(detail.Id, detail.Level));
            Acknowledged?.Invoke();
            if (_selectedId == detail.Id)
            {
                await LoadAsync(detail.Id, response.IsAcknowledged ? "" : "Die Warnung hat sich geändert. Bitte erneut ansehen.");
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            Message = ErrorText.For(exception);
        }
    }
}
