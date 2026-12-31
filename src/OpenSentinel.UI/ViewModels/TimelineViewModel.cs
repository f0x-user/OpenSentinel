using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

public enum TimeRange
{
    QuarterHour,
    Hour,
    Day,
    Week,
    Custom,
}

public sealed record RangeOption(TimeRange Range, string Name)
{
    public override string ToString() => Name;
}

public sealed partial class KindOption(TimelineKind kind) : ObservableObject
{
    [ObservableProperty]
    public partial bool IsChecked { get; set; } = true;

    public TimelineKind Kind { get; } = kind;

    public string Name { get; } = TimelineRow.KindName(kind);
}

/// <summary>Ein Eintrag der Zeitleiste in Anzeigeform.</summary>
public sealed class TimelineRow(TimelineEntry entry, TimeProvider time)
{
    public Guid? AlertId { get; } = entry.AlertId;

    public string Time { get; } = Format.Time(entry.TimeUtc, time);

    public string Kind { get; } = entry.Level is { } level
        ? $"{KindName(entry.Kind)} ({Core.Text.DisplayText.Level(level)})"
        : KindName(entry.Kind);

    public string Program { get; } = entry.Program is null && entry.ProcessId is null ? "" : Format.Program(entry.Program);

    public string ProgramPath { get; } = Format.Text(entry.Program)
        + (entry.ProcessId is { } pid ? $" (PID {pid})" : "");

    public string Action { get; } = Format.Text(entry.Action);

    public string Target { get; } = Format.Text(entry.Target);

    public string Detail { get; } = Format.Text(entry.Detail);

    public string Attribution { get; } = entry.Attribution is { } quality ? Format.Quality(quality) : "";

    public static string KindName(TimelineKind kind) => kind switch
    {
        TimelineKind.ProcessStart => "Prozessstart",
        TimelineKind.ProcessEnd => "Prozessende",
        TimelineKind.File => "Datei",
        TimelineKind.Registry => "Registry",
        TimelineKind.Connection => "Verbindung",
        TimelineKind.Dns => "DNS",
        TimelineKind.Alert => "Warnung",
        TimelineKind.Gap => "Überwachungslücke",
        _ => "Einstellungsänderung",
    };

    public override string ToString() => $"{Time}, {Kind}, {Program}, {Action}, {Target}";
}

/// <summary>Seite „Zeitleiste“.</summary>
public sealed partial class TimelineViewModel : ObservableObject
{
    public const int Limit = 500;
    private const string TimeFormat = "dd.MM.yyyy HH:mm";
    private static readonly string[] InputFormats = ["d.M.yyyy H:mm", "d.M.yyyy H:mm:ss"];

    private readonly ISentinelClient _client;
    private readonly TimeProvider _time;
    private CancellationTokenSource? _search;
    private ProcessKey? _process;
    private (string From, string To) _suggested;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCustom))]
    public partial RangeOption SelectedRange { get; set; } = Ranges[1];

    [ObservableProperty]
    public partial string FromText { get; set; }

    [ObservableProperty]
    public partial string ToText { get; set; }

    [ObservableProperty]
    public partial string SearchText { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProcess))]
    public partial string ProcessName { get; private set; } = "";

    [ObservableProperty]
    public partial IReadOnlyList<TimelineRow> Rows { get; private set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection), nameof(HasAlert))]
    [NotifyCanExecuteChangedFor(nameof(OpenAlertCommand))]
    public partial TimelineRow? Selected { get; set; }

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    [ObservableProperty]
    public partial bool IsLoading { get; private set; }

    public TimelineViewModel(ISentinelClient client, TimeProvider time)
    {
        _client = client;
        _time = time;
        FromText = ToText = "";
        Suggest();
    }

    public static IReadOnlyList<RangeOption> Ranges { get; } =
    [
        new(TimeRange.QuarterHour, "Letzte 15 Minuten"),
        new(TimeRange.Hour, "Letzte Stunde"),
        new(TimeRange.Day, "Letzte 24 Stunden"),
        new(TimeRange.Week, "Letzte 7 Tage"),
        new(TimeRange.Custom, "Von – bis"),
    ];

    public IReadOnlyList<KindOption> Kinds { get; } = [.. Enum.GetValues<TimelineKind>().Select(kind => new KindOption(kind))];

    public bool IsCustom => SelectedRange.Range == TimeRange.Custom;

    public bool HasProcess => _process is not null;

    public bool HasSelection => Selected is not null;

    public bool HasAlert => Selected?.AlertId is not null;

    public event Action<Guid>? AlertRequested;

    // Die Oberfläche läuft lange: Unveränderte Vorschläge sollen nicht den Stand vom Programmstart zeigen.
    partial void OnSelectedRangeChanged(RangeOption value)
    {
        if (value.Range == TimeRange.Custom && (FromText, ToText) == _suggested)
        {
            Suggest();
        }
    }

    private void Suggest()
    {
        var now = _time.GetLocalNow().DateTime;
        _suggested = (now.AddHours(-1).ToString(TimeFormat, Format.German), now.ToString(TimeFormat, Format.German));
        (FromText, ToText) = _suggested;
    }

    public void SetProcess(ProcessKey process, string name)
    {
        _process = process;
        ProcessName = $"{name} (PID {process.ProcessId})";
        OnPropertyChanged(nameof(HasProcess));
    }

    [RelayCommand]
    private void RemoveProcess()
    {
        _process = null;
        ProcessName = "";
        OnPropertyChanged(nameof(HasProcess));
        _ = SearchAsync();
    }

    [RelayCommand(CanExecute = nameof(HasAlert))]
    private void OpenAlert()
    {
        if (Selected?.AlertId is { } id)
        {
            AlertRequested?.Invoke(id);
        }
    }

    /// <summary>Sucht neu; eine noch laufende Suche wird abgebrochen und ihr Ergebnis verworfen.</summary>
    [RelayCommand(AllowConcurrentExecutions = true)]
    public async Task SearchAsync()
    {
        _search?.Cancel();
        _search = null;
        IsLoading = false;
        if (CreateRequest() is not { } request)
        {
            return;
        }

        using var search = new CancellationTokenSource();
        var token = search.Token;
        _search = search;
        IsLoading = true;
        Message = "Wird geladen …";
        try
        {
            var response = await _client.SendAsync<TimelineResponse>(request, token);
            if (token.IsCancellationRequested)
            {
                return;
            }

            Selected = null;
            Rows = [.. response.Entries.Select(entry => new TimelineRow(entry, _time))];
            Message = response.IsTruncated
                ? "Weitere Treffer: Zeitraum oder Filter eingrenzen."
                : Rows.Count == 0 ? "Keine Treffer." : $"{Format.Number(Rows.Count)} Treffer";
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception, token))
        {
            if (!token.IsCancellationRequested)
            {
                Rows = [];
                Message = ErrorText.For(exception);
            }
        }
        catch (OperationCanceledException)
        {
            // Von einer neueren Suche abgelöst.
        }
        finally
        {
            if (_search == search)
            {
                _search = null;
                IsLoading = false;
            }
        }
    }

    // Nur was der Dienst annimmt: Bei unzulässigen Werten würde er die Verbindung beenden.
    private TimelineRequest? CreateRequest()
    {
        var kinds = Kinds.Where(option => option.IsChecked).Select(option => option.Kind).ToList();
        if (kinds.Count == 0)
        {
            Message = "Mindestens eine Art auswählen.";
            return null;
        }

        var to = _time.GetUtcNow().UtcDateTime;
        DateTime from;
        if (IsCustom)
        {
            if (ToUtc(FromText) is not { } start || ToUtc(ToText) is not { } end)
            {
                Message = "Bitte Datum und Uhrzeit als TT.MM.JJJJ HH:MM eingeben.";
                return null;
            }

            // Die genannte Endminute gehört ganz dazu.
            (from, to) = (start, end.Second == 0 ? end.AddMinutes(1).AddTicks(-1) : end);
        }
        else
        {
            from = to - SelectedRange.Range switch
            {
                TimeRange.QuarterHour => TimeSpan.FromMinutes(15),
                TimeRange.Hour => TimeSpan.FromHours(1),
                TimeRange.Day => TimeSpan.FromDays(1),
                _ => TimeSpan.FromDays(7),
            };
        }

        var search = SearchText.Trim();
        var request = new TimelineRequest(
            from, to, kinds,
            search.Length == 0 ? null : search[..Math.Min(search.Length, TimelineRequest.MaxSearchLength)],
            _process, Limit);
        if (!request.IsValid)
        {
            Message = "Der Zeitraum ist ungültig: „Von“ muss vor „Bis“ liegen.";
            return null;
        }

        return request;
    }

    private DateTime? ToUtc(string text)
    {
        if (!DateTime.TryParseExact(text.Trim(), InputFormats, Format.German, DateTimeStyles.None, out var local)
            || local.Year is < 2000 or >= 2199
            // Bei der Umstellung auf Sommerzeit gibt es eine Stunde nicht.
            || _time.LocalTimeZone.IsInvalidTime(local))
        {
            return null;
        }

        return TimeZoneInfo.ConvertTimeToUtc(local, _time.LocalTimeZone);
    }
}
