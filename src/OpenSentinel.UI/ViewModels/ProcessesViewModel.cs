using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Ein Prozess im Baum. Bleibt über Aktualisierungen dasselbe Objekt, damit Auswahl und Aufklappen halten.</summary>
public sealed partial class ProcessRow : ObservableObject
{
    private const double IndentStep = 18;

    // Tiefer rückt nichts ein, sonst schöbe eine lange Kette die Namen aus der Spalte.
    private const int MaxIndentDepth = 12;

    [ObservableProperty]
    public partial bool IsExpanded { get; set; } = true;

    [ObservableProperty]
    public partial bool HasChildren { get; internal set; }

    [ObservableProperty]
    public partial double Indent { get; internal set; }

    [ObservableProperty]
    public partial string Name { get; private set; } = "";

    [ObservableProperty]
    public partial string Path { get; private set; } = "";

    [ObservableProperty]
    public partial string Elevated { get; private set; } = "";

    [ObservableProperty]
    public partial string Signature { get; private set; } = "";

    [ObservableProperty]
    public partial string Signer { get; private set; } = "";

    internal ProcessRow(ProcessKey key) => Key = key;

    public ProcessKey Key { get; }

    public int Pid => Key.ProcessId;

    internal ProcessKey? ParentKey { get; private set; }

    internal List<ProcessRow> Children { get; } = [];

    internal void SetDepth(int depth) => Indent = Math.Min(depth, MaxIndentDepth) * IndentStep;

    internal void Update(ProcessSummary summary)
    {
        ParentKey = summary.ParentKey;
        Name = summary.ImagePath is null ? $"PID {Pid} (unbekannt)" : Format.Program(summary.ImagePath);
        Path = Format.Text(summary.ImagePath);
        Elevated = Format.Elevated(summary.IsElevated);
        Signature = Format.Signature(summary.Signature);
        Signer = Format.Text(summary.Signer);
    }

    public override string ToString() => $"{Name}, PID {Pid}";
}

/// <summary>Seite „Prozesse“. Der Baum wird als flache Liste gezeigt, damit sie auch groß flüssig bleibt.</summary>
public sealed partial class ProcessesViewModel(ISentinelClient poll, ISentinelClient action, TimeProvider time) : ObservableObject
{
    private readonly Dictionary<ProcessKey, ProcessRow> _rows = [];
    private List<ProcessRow> _roots = [];
    private Task? _refresh;
    private ProcessKey? _selectedKey;
    private int _load;

    [ObservableProperty]
    public partial ProcessRow? Selected { get; set; }

    [ObservableProperty]
    public partial string SearchText { get; set; } = "";

    [ObservableProperty]
    public partial string Summary { get; private set; } = "";

    [ObservableProperty]
    public partial string Message { get; private set; } = "";

    [ObservableProperty]
    public partial string DetailMessage { get; private set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetail), nameof(HasNoDetail))]
    [NotifyCanExecuteChangedFor(nameof(ShowInTimelineCommand), nameof(ReloadCommand))]
    public partial ProcessDetail? Detail { get; private set; }

    /// <summary>Die sichtbaren Zeilen in Baumreihenfolge.</summary>
    public ObservableCollection<ProcessRow> Rows { get; } = [];

    public bool HasDetail => Detail is not null;

    public bool HasNoDetail => Detail is null;

    public event Action<ProcessKey, string>? TimelineRequested;

    /// <summary>Lädt die Prozessliste; läuft schon eine Abfrage, wird auf sie gewartet.</summary>
    public Task RefreshAsync() => _refresh is { IsCompleted: false } running ? running : _refresh = LoadListAsync();

    partial void OnSearchTextChanged(string value) => Fill();

    partial void OnSelectedChanged(ProcessRow? value)
    {
        // Eine leere Auswahl entsteht beim Zuklappen oder Filtern; die Einzelheiten bleiben stehen.
        if (value is not null && value.Key != _selectedKey)
        {
            _selectedKey = value.Key;
            Detail = null;
            _ = LoadDetailAsync(value.Key);
        }
    }

    private async Task LoadListAsync()
    {
        try
        {
            var response = await poll.SendAsync<ProcessesResponse>(new ProcessesRequest());
            Build(response.Processes);
            Message = "";
            Summary = response.IsTruncated
                ? $"{Format.Number(response.Processes.Count)} Prozesse; weitere sind nicht enthalten."
                : $"{Format.Number(response.Processes.Count)} laufende Prozesse";
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            Message = ErrorText.For(exception);
        }
    }

    private void Build(IReadOnlyList<ProcessSummary> processes)
    {
        var present = new HashSet<ProcessKey>();
        foreach (var summary in processes)
        {
            present.Add(summary.Key);
            if (!_rows.TryGetValue(summary.Key, out var row))
            {
                row = new ProcessRow(summary.Key);
                row.PropertyChanged += (_, change) =>
                {
                    if (change.PropertyName == nameof(ProcessRow.IsExpanded))
                    {
                        Fill();
                    }
                };
                _rows.Add(summary.Key, row);
            }

            row.Update(summary);
            row.Children.Clear();
        }

        foreach (var gone in _rows.Keys.Where(key => !present.Contains(key)).ToList())
        {
            _rows.Remove(gone);
        }

        var ordered = _rows.Values.OrderBy(row => row.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(row => row.Pid).ToList();
        _roots = [];
        foreach (var row in ordered)
        {
            if (row.ParentKey is { } key && key != row.Key && _rows.TryGetValue(key, out var parent))
            {
                parent.Children.Add(row);
            }
            else
            {
                _roots.Add(row);
            }
        }

        // Ein Kreis hat keine Wurzel: Eines seiner Glieder wird oben eingehängt und dort herausgelöst.
        var reached = new HashSet<ProcessRow>();
        foreach (var root in _roots)
        {
            Reach(root, reached);
        }

        foreach (var row in ordered.Where(row => !reached.Contains(row)))
        {
            if (!reached.Contains(row))
            {
                _rows[row.ParentKey!.Value].Children.Remove(row);
                _roots.Add(row);
                Reach(row, reached);
            }
        }

        Fill();
    }

    private static void Reach(ProcessRow start, HashSet<ProcessRow> reached)
    {
        var open = new Stack<ProcessRow>();
        open.Push(start);
        while (open.TryPop(out var row))
        {
            if (reached.Add(row))
            {
                row.Children.ForEach(open.Push);
            }
        }
    }

    private void Fill()
    {
        var search = SearchText.Trim();
        var visited = new List<(ProcessRow Row, int Parent)>();

        // Ohne Rekursion: Die Tiefe des Baums bestimmen fremde Programme.
        var open = new Stack<(ProcessRow Row, int Depth, int Parent)>();
        Push(_roots, 0, -1);
        while (open.TryPop(out var next))
        {
            var (row, depth, parent) = next;
            row.SetDepth(depth);
            row.HasChildren = row.Children.Count > 0;
            visited.Add((row, parent));

            // Bei einer Suche zählt das Aufklappen nicht: Treffer und ihre Vorfahren sind immer sichtbar.
            if (search.Length > 0 || row.IsExpanded)
            {
                Push(row.Children, depth + 1, visited.Count - 1);
            }
        }

        // Kinder stehen hinter ihren Eltern, rückwärts erreicht ein Treffer also alle Vorfahren.
        var found = visited.Select(entry => search.Length == 0 || Matches(entry.Row, search)).ToArray();
        for (var i = visited.Count - 1; i >= 0; i--)
        {
            if (found[i] && visited[i].Parent >= 0)
            {
                found[visited[i].Parent] = true;
            }
        }

        Sync([.. visited.Where((_, index) => found[index]).Select(entry => entry.Row)]);

        void Push(List<ProcessRow> rows, int depth, int parent)
        {
            for (var i = rows.Count - 1; i >= 0; i--)
            {
                open.Push((rows[i], depth, parent));
            }
        }
    }

    private static bool Matches(ProcessRow row, string search) =>
        row.Name.Contains(search, StringComparison.CurrentCultureIgnoreCase)
        || row.Path.Contains(search, StringComparison.CurrentCultureIgnoreCase)
        || (int.TryParse(search, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) && row.Pid == pid);

    // Ändert nur, was sich unterscheidet, damit Auswahl und Bildlauf erhalten bleiben.
    private void Sync(List<ProcessRow> visible)
    {
        var keep = visible.ToHashSet();
        for (var i = Rows.Count - 1; i >= 0; i--)
        {
            if (!keep.Contains(Rows[i]))
            {
                Rows.RemoveAt(i);
            }
        }

        var shown = Rows.ToHashSet();
        for (var i = 0; i < visible.Count; i++)
        {
            if (!shown.Contains(visible[i]))
            {
                Rows.Insert(i, visible[i]);
            }
            else if (Rows[i] != visible[i])
            {
                Rows.Move(Rows.IndexOf(visible[i]), i);
            }
        }

        Selected = _selectedKey is { } key && _rows.TryGetValue(key, out var row) && keep.Contains(row) ? row : null;
    }

    private async Task LoadDetailAsync(ProcessKey key)
    {
        var load = ++_load;
        DetailMessage = "";
        try
        {
            var response = await action.SendAsync<ProcessDetailsResponse>(new ProcessDetailsRequest(key));
            if (load == _load)
            {
                Detail = ProcessDetail.From(response, time);
            }
        }
        catch (Exception exception) when (ErrorText.IsExpected(exception))
        {
            if (load == _load)
            {
                DetailMessage = ErrorText.For(exception);
            }
        }
    }

    private bool HasSelection() => _selectedKey is not null;

    [RelayCommand(CanExecute = nameof(HasSelection), AllowConcurrentExecutions = true)]
    private Task ReloadAsync() => _selectedKey is { } key ? LoadDetailAsync(key) : Task.CompletedTask;

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private void ShowInTimeline()
    {
        if (_selectedKey is { } key)
        {
            TimelineRequested?.Invoke(key, _rows.TryGetValue(key, out var row) ? row.Name : $"PID {key.ProcessId}");
        }
    }
}
