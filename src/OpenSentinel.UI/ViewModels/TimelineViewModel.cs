using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

public enum TimeRange
{
    QuarterHour,
    Hour,
    Day,
    Week,
    Custom,
}

/// <summary>Ein Eintrag der Zeitraumauswahl; verglichen wird der Bereich, nicht der Text.</summary>
public sealed partial class RangeOption(TimeRange range) : ObservableObject
{
    [ObservableProperty]
    public partial string Name { get; internal set; } = "";

    public TimeRange Range { get; } = range;

    public override string ToString() => Name;
}

public sealed partial class KindOption(TimelineKind kind) : ObservableObject
{
    [ObservableProperty]
    public partial bool IsChecked { get; set; } = true;

    [ObservableProperty]
    public partial string Name { get; internal set; } = "";

    public TimelineKind Kind { get; } = kind;
}

/// <summary>Ein Eintrag der Zeitleiste in Anzeigeform.</summary>
public sealed class TimelineRow(TimelineEntry entry, TimeProvider time, Localizer text)
{
    public Guid? AlertId { get; } = entry.AlertId;

    public string Time { get; } = Format.Time(entry.TimeUtc, time, text);

    public string Kind { get; } = entry.Level is { } level
        ? text.Format("Timeline.KindWithLevel", KindName(entry.Kind, text), DisplayText.Level(level, text.Culture))
        : KindName(entry.Kind, text);

    public string Program { get; } = entry.Program is null && entry.ProcessId is null ? "" : Format.Program(entry.Program, text);

    public string ProgramPath { get; } = entry.ProcessId is { } pid
        ? DisplayText.ProgramWithPid(entry.Program, pid, text.Culture)
        : Format.Text(entry.Program);

    public string Action { get; } = text.Render(entry.Action);

    public string Target { get; } = text.Render(entry.Target);

    public string Detail { get; } = text.Render(entry.Detail);

    public string Attribution { get; } = entry.Attribution is { } quality ? Format.Quality(quality, text) : "";

    public static string KindName(TimelineKind kind, Localizer text) =>
        text[$"TimelineKind.{(Enum.IsDefined(kind) ? kind : TimelineKind.Configuration)}"];

    public override string ToString() => $"{Time}, {Kind}, {Program}, {Action}, {Target}";
}

/// <summary>Seite „Zeitleiste“.</summary>
public sealed partial class TimelineViewModel : ObservableObject
{
    public const int Limit = 500;

    private readonly ISentinelClient _client;
    private readonly TimeProvider _time;
    private readonly Localizer _text;
    private CancellationTokenSource? _search;
    private ProcessKey? _process;
    private string? _processPath;
    private IReadOnlyList<TimelineEntry> _entries = [];
    private Func<string> _message = () => "";
    private (string From, string To) _suggested;

    // Die Sprache, in deren Schreibweise die Felder „Von“ und „Bis“ gerade stehen.
    private CultureInfo _inputCulture;
    private string _inputFormat = "";
    private string[] _inputFormats = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCustom))]
    public partial RangeOption SelectedRange { get; set; }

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

    public TimelineViewModel(ISentinelClient client, TimeProvider time, Localizer? text = null)
    {
        _client = client;
        _time = time;
        _text = text ?? new Localizer();
        Ranges = [.. Enum.GetValues<TimeRange>().Select(range => new RangeOption(range))];
        Kinds = [.. Enum.GetValues<TimelineKind>().Select(kind => new KindOption(kind))];
        SelectedRange = Ranges[(int)TimeRange.Hour];
        _inputCulture = _text.Culture;
        Name();
        FromText = ToText = "";
        Suggest();
    }

    public IReadOnlyList<RangeOption> Ranges { get; }

    public IReadOnlyList<KindOption> Kinds { get; }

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
        _suggested = (Input(now.AddHours(-1)), Input(now));
        (FromText, ToText) = _suggested;
    }

    /// <param name="imagePath">Programmpfad, sofern bekannt.</param>
    public void SetProcess(ProcessKey process, string? imagePath)
    {
        _process = process;
        _processPath = imagePath;
        ShowProcess();
        OnPropertyChanged(nameof(HasProcess));
    }

    /// <summary>Bildet alles Angezeigte in der neuen Sprache neu, ohne den Dienst zu fragen.</summary>
    public void Relocalize()
    {
        // Eingaben in die neue Schreibweise übertragen, ehe sie gelesen werden; Unverständliches bleibt stehen.
        var from = Read(FromText);
        var to = Read(ToText);
        var suggested = (From: Read(_suggested.From), To: Read(_suggested.To));
        Name();
        FromText = from is { } start ? Input(start) : FromText;
        ToText = to is { } end ? Input(end) : ToText;
        if (suggested is { From: { } suggestedFrom, To: { } suggestedTo })
        {
            _suggested = (Input(suggestedFrom), Input(suggestedTo));
        }

        ShowProcess();
        var selected = Selected is null ? -1 : Rows.ToList().IndexOf(Selected);
        Build();
        Selected = selected >= 0 && selected < Rows.Count ? Rows[selected] : null;
        Message = _message();
    }

    private void Name()
    {
        _inputCulture = _text.Culture;
        _inputFormat = _text["Timeline.InputFormat"];
        _inputFormats = _text["Timeline.InputFormats"].Split(';');
        foreach (var range in Ranges)
        {
            range.Name = _text[$"Timeline.{range.Range}"];
        }

        foreach (var kind in Kinds)
        {
            kind.Name = TimelineRow.KindName(kind.Kind, _text);
        }
    }

    private void ShowProcess() => ProcessName = _process is { } process
        ? DisplayText.ProgramWithPid(
            string.IsNullOrEmpty(_processPath) ? null : Format.Program(_processPath, _text), process.ProcessId, _text.Culture)
        : "";

    private void Build() => Rows = [.. _entries.Select(entry => new TimelineRow(entry, _time, _text))];

    private void Report(Func<string> message)
    {
        _message = message;
        Message = message();
    }

    private void Report(string key) => Report(() => _text[key]);

    private string Input(DateTime local) => local.ToString(_inputFormat, _inputCulture);

    private DateTime? Read(string input) =>
        DateTime.TryParseExact(input.Trim(), _inputFormats, _inputCulture, DateTimeStyles.None, out var local) ? local : null;

    [RelayCommand]
    private void RemoveProcess()
    {
        _process = null;
        _processPath = null;
        ShowProcess();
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
        Report("Timeline.Loading");
        try
        {
            var response = await _client.SendAsync<TimelineResponse>(request, token);
            if (token.IsCancellationRequested)
            {
                return;
            }

            Selected = null;
            _entries = response.Entries;
            Build();
            var count = Rows.Count;
            if (response.IsTruncated || count == 0)
            {
                Report(response.IsTruncated ? "Timeline.Truncated" : "Timeline.NoMatches");
            }
            else
            {
                Report(() => _text.Count("Timeline.Matches", count));
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception, token))
        {
            if (!token.IsCancellationRequested)
            {
                _entries = [];
                Build();
                Report(ErrorText.For(exception));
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
            Report("Timeline.NoKind");
            return null;
        }

        var to = _time.GetUtcNow().UtcDateTime;
        DateTime from;
        if (IsCustom)
        {
            if (ToUtc(FromText) is not { } start || ToUtc(ToText) is not { } end)
            {
                Report("Timeline.BadInput");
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
            Report("Timeline.BadRange");
            return null;
        }

        return request;
    }

    private DateTime? ToUtc(string text)
    {
        if (Read(text) is not { } local
            || local.Year is < 2000 or >= 2199
            // Bei der Umstellung auf Sommerzeit gibt es eine Stunde nicht.
            || _time.LocalTimeZone.IsInvalidTime(local))
        {
            return null;
        }

        return TimeZoneInfo.ConvertTimeToUtc(local, _time.LocalTimeZone);
    }
}
