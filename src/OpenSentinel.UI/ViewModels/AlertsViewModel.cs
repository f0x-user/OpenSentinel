using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Eine Zeile der Warnungsliste.</summary>
public sealed class AlertItem(AlertSummary summary, TimeProvider time, Localizer text)
{
    public AlertSummary Summary { get; } = summary;

    public RiskLevel Level => Summary.Level;

    public string LevelText { get; } = DisplayText.Level(summary.Level, text.Culture);

    public string Time { get; } = Format.Time(summary.LastUtc, time, text);

    public string Title { get; } = text.Render(summary.Title);

    public string Program { get; } = Format.Program(summary.Program, text);

    public string ProgramPath { get; } = Format.Text(summary.Program);

    public string Reason { get; } = text.Render(summary.Reason);

    public string Status { get; } = text[summary.AcknowledgedUtc is null ? "Alerts.StatusOpen" : "Alerts.StatusAcknowledged"];

    public override string ToString() => $"{LevelText}, {Time}, {Title}, {Program}, {Status}";
}

/// <summary>Ein Eintrag der Stufenauswahl. Bleibt beim Sprachwechsel dasselbe Objekt; verglichen wird die Stufe.</summary>
public sealed partial class LevelFilter(RiskLevel? level) : ObservableObject
{
    [ObservableProperty]
    public partial string Name { get; internal set; } = "";

    public RiskLevel? Level { get; } = level;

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
    /// <summary>Der Pfad unverändert, für den Export.</summary>
    public string ProgramPath { get; init; } = "";

    public bool HasCaveats => Caveats.Count > 0;

    public static AlertDetail From(AlertDetailsResponse response, TimeProvider time, Localizer text)
    {
        var alert = response.Alert;
        return new AlertDetail(
            alert.Id,
            alert.Level,
            text.Render(alert.Title),
            DisplayText.Level(alert.Level, text.Culture),
            DisplayText.Certainty(alert.Confidence, text.Culture),
            DisplayText.ProgramWithPid(alert.Program, alert.Process.ProcessId, text.Culture),
            text.Format("Alerts.Period", Format.Time(alert.FirstUtc, time, text), Format.Time(alert.LastUtc, time, text))
                + (alert.Occurrences > 1 ? $" {text.Format("Alerts.Repetitions", alert.Occurrences)}" : ""),
            text.Render(alert.Reason),
            [.. alert.Steps.Select(step => Step(step, time, text))],
            [.. alert.Caveats.Select(text.Render)],
            response.AcknowledgedUtc is not null,
            response.AcknowledgedUtc is { } seen
                ? text.Format("Alerts.AcknowledgedAt", Format.Time(seen, time, text))
                : text["Alerts.Open"])
        {
            ProgramPath = alert.Program,
        };
    }

    private static StepView Step(AlertStep step, TimeProvider time, Localizer text)
    {
        // Beim Auslesen von Computerdaten sind es Schlüssel, Abfragen und Programme.
        var sources = step.Indicator == IndicatorKind.SystemProfiling;
        var files = string.Join('\n', step.Files.Select(file => Format.Text(sources ? DisplayText.Source(file, text.Culture) : file)));
        if (step.FileCount > step.Files.Count && step.Files.Count > 0)
        {
            files += "\n" + text.Format(sources ? "Alerts.Total" : "Alerts.TotalFiles", Format.Number(step.FileCount, text));
        }

        return new StepView(
            Format.Time(step.TimeUtc, time, text),
            DisplayText.Statement(step.Kind, text.Culture),
            text.Render(step.Text),
            step.Process is { } key ? DisplayText.ProgramWithPid(step.Program, key.ProcessId, text.Culture) : Format.Text(step.Program),
            text[sources ? "Alerts.Locations" : "Alerts.Files"],
            files,
            Format.Text(step.Target),
            step.Bytes is { } bytes ? text.Format(bytes == 1 ? "Alerts.Bytes.One" : "Alerts.Bytes", Format.Bytes(bytes, text), Format.Number(bytes, text)) : "");
    }
}

/// <summary>Seite „Warnungen“.</summary>
public sealed partial class AlertsViewModel : ObservableObject
{
    private readonly ISentinelClient client;
    private readonly TimeProvider time;
    private readonly Localizer text;
    private AlertsResponse? _response;
    private AlertDetailsResponse? _detailResponse;
    private Func<string> _message = () => "";
    private IReadOnlyList<AlertItem> _all = [];
    private Guid? _selectedId;
    private int _load;
    private bool _filling;

    [ObservableProperty]
    public partial AlertItem? Selected { get; set; }

    [ObservableProperty]
    public partial LevelFilter SelectedFilter { get; set; }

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
    public partial string Summary { get; private set; } = "";

    /// <summary>Die Meldestufe; offene Warnungen darunter werden nur gezählt.</summary>
    [ObservableProperty]
    public partial RiskLevel MinimumLevel { get; set; }

    /// <summary>Leer, wenn keine geladene offene Warnung unter der Meldestufe liegt.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUnreported))]
    public partial string Unreported { get; private set; } = "";

    public bool HasUnreported => Unreported.Length > 0;

    public AlertsViewModel(ISentinelClient client, TimeProvider time, Localizer? text = null)
    {
        this.client = client;
        this.time = time;
        this.text = text ?? new Localizer();
        Filters = [new(null), .. Enum.GetValues<RiskLevel>().OrderDescending().Select(level => new LevelFilter(level))];
        SelectedFilter = Filters[0];
        Name();
        Build();
        MinimumLevel = RiskLevel.Medium;
    }

    public IReadOnlyList<LevelFilter> Filters { get; }

    public ObservableCollection<AlertItem> Items { get; } = [];

    public ExportViewModel? Export { get; init; }

    public bool HasDetail => Detail is not null;

    public bool HasNoDetail => Detail is null;

    /// <summary>Eine Bestätigung wurde angenommen oder abgelehnt; der Stand muss neu geladen werden.</summary>
    public event Action? Acknowledged;

    public void SetAlerts(AlertsResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        var before = _all.FirstOrDefault(item => item.Summary.Id == _selectedId)?.Summary;
        _response = response;
        Build();

        var after = _all.FirstOrDefault(item => item.Summary.Id == _selectedId)?.Summary;
        if (after is not null && after != before)
        {
            _ = LoadAsync(after.Id);
        }
    }

    /// <summary>Bildet alles Angezeigte in der neuen Sprache neu, ohne den Dienst zu fragen.</summary>
    public void Relocalize()
    {
        Name();
        Build();
        if (Detail is { } detail && _detailResponse?.Alert.Id == detail.Id)
        {
            Detail = AlertDetail.From(_detailResponse, time, text);
        }

        Message = _message();
    }

    private void Name()
    {
        foreach (var filter in Filters)
        {
            filter.Name = filter.Level is { } level ? DisplayText.Level(level, text.Culture) : text["Alerts.AllLevels"];
        }
    }

    private void Build()
    {
        if (_response is not { } response)
        {
            Summary = text["Alerts.NotLoaded"];
            return;
        }

        _all = [.. response.Alerts.Select(alert => new AlertItem(alert, time, text))];
        Summary = text.Count(response.IsTruncated ? "Alerts.CountTruncated" : "Alerts.Count", _all.Count);
        ShowUnreported();
        Fill();
    }

    partial void OnMinimumLevelChanged(RiskLevel value) => ShowUnreported();

    private void ShowUnreported()
    {
        var count = _response?.Alerts.Count(alert => alert.AcknowledgedUtc is null && alert.Level < MinimumLevel) ?? 0;
        Unreported = count > 0 ? text.Format("Common.Unreported", Format.Number(count, text)) : "";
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
                || item.Reason.Contains(search, StringComparison.CurrentCultureIgnoreCase));
    }

    private void Show(Func<string> message)
    {
        _message = message;
        Message = message();
    }

    private async Task LoadAsync(Guid id, string messageKey = "")
    {
        var load = ++_load;
        Show(messageKey.Length == 0 ? () => "" : () => text[messageKey]);
        if (Detail?.Id != id)
        {
            Detail = null;
        }

        try
        {
            var response = await client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(id));
            if (load == _load)
            {
                _detailResponse = response;
                Detail = AlertDetail.From(response, time, text);
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            if (load == _load)
            {
                var key = ErrorText.For(exception);
                Show(() => text[key]);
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
                await LoadAsync(detail.Id, response.IsAcknowledged ? "" : "Alerts.Changed");
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            var key = ErrorText.For(exception);
            Show(() => text[key]);
        }
    }
}
