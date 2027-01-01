using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class ProcessesViewModelTests
{
    private readonly FakeClient _poll = new();
    private readonly FakeClient _action = new();
    private readonly ProcessesViewModel _view;

    public ProcessesViewModelTests() => _view = new ProcessesViewModel(_poll, _action, new FixedTime());

    private Task Load(params ProcessSummary[] processes)
    {
        _poll.Answer = (_, _) => Task.FromResult<PipeResponse>(new ProcessesResponse(processes, false));
        return _view.RefreshAsync();
    }

    private string Tree() => string.Join(' ', _view.Rows.Select(row => $"{row.Indent / 18}:{row.Pid}"));

    [Fact]
    public async Task Baut_den_Baum_und_setzt_fehlende_Eltern_nach_oben()
    {
        await Load(
            SampleData.Process(1, null, @"C:\a.exe"),
            SampleData.Process(2, 1, @"C:\b.exe"),
            SampleData.Process(3, 99, @"C:\c.exe"),
            SampleData.Process(4, 4, @"C:\d.exe"));

        Assert.Equal("0:1 1:2 0:3 0:4", Tree());
        Assert.True(_view.Rows[0].HasChildren);
    }

    [Fact]
    public async Task Kreise_fuehren_nicht_zur_Endlosschleife()
    {
        await Load(
            SampleData.Process(1, 3, @"C:\a.exe"),
            SampleData.Process(2, 1, @"C:\b.exe"),
            SampleData.Process(3, 2, @"C:\c.exe"),
            SampleData.Process(4, 2, @"C:\d.exe"));

        Assert.Equal([1, 2, 3, 4], _view.Rows.Select(row => row.Pid).Order());
        Assert.Equal(0, _view.Rows[0].Indent);
    }

    [Fact]
    public async Task Eine_sehr_tiefe_Kette_bringt_die_Anzeige_nicht_zum_Absturz()
    {
        const int Depth = 20_000;
        await Load([.. Enumerable.Range(1, Depth).Select(id => SampleData.Process(id, id == 1 ? null : id - 1, @"C:\a.exe"))]);
        Assert.Equal(Depth, _view.Rows.Count);
        Assert.Equal(12 * 18, _view.Rows[^1].Indent);

        _view.SearchText = "a.exe";
        Assert.Equal(Depth, _view.Rows.Count);
    }

    [Fact]
    public async Task Suche_zeigt_Treffer_mit_Vorfahren()
    {
        await _view.RefreshAsync();
        _view.Rows.First(row => row.Pid == 2400).IsExpanded = false;

        _view.SearchText = "hilfsprozess";
        Assert.Equal("0:2400 1:5120 2:5300", Tree());

        _view.SearchText = "912";
        Assert.Equal("0:4 1:600 2:912", Tree());

        _view.SearchText = @"c:\tools";
        Assert.Equal("0:2400 1:6200", Tree());

        _view.SearchText = "gibt es nicht";
        Assert.Empty(_view.Rows);
    }

    [Fact]
    public async Task Auswahl_und_Zuklappen_bleiben_beim_Aktualisieren()
    {
        await _view.RefreshAsync();
        var editor = _view.Rows.First(row => row.Pid == 5120);
        _view.Selected = editor;
        editor.IsExpanded = false;
        Assert.DoesNotContain(_view.Rows, row => row.Pid == 5300);

        await _view.RefreshAsync();

        Assert.Same(editor, _view.Selected);
        Assert.Same(editor, _view.Rows.First(row => row.Pid == 5120));
        Assert.False(editor.IsExpanded);
        Assert.Equal(1, _action.Count<ProcessDetailsRequest>());
    }

    [Fact]
    public async Task Neue_und_beendete_Prozesse_werden_eingefuegt_und_entfernt()
    {
        await Load(SampleData.Process(1, null, @"C:\b.exe"), SampleData.Process(2, null, @"C:\c.exe"));
        var kept = _view.Rows[1];

        await Load(SampleData.Process(2, null, @"C:\c.exe"), SampleData.Process(3, null, @"C:\a.exe"));

        Assert.Equal([3, 2], _view.Rows.Select(row => row.Pid));
        Assert.Same(kept, _view.Rows[1]);
    }

    [Fact]
    public async Task Einzelheiten_nur_bei_Auswahl_und_auf_Wunsch()
    {
        await _view.RefreshAsync();
        Assert.Equal(0, _action.Count<ProcessDetailsRequest>());
        Assert.False(_view.ShowInTimelineCommand.CanExecute(null));

        _view.Selected = _view.Rows.First(row => row.Pid == 4001);

        var detail = _view.Detail!;
        Assert.Contains("(PID 4001)", detail.Title, StringComparison.Ordinal);
        Assert.True(detail.IsTruncated);
        Assert.Equal(("TCP ausgehend", "203.0.113.10:443"), (detail.Connections[0].Protocol, detail.Connections[0].Remote));
        Assert.Equal("exakt", detail.DnsQueries[0].Quality);
        Assert.Equal("Lesen angefordert 3×, geöffnet 1×", detail.Files[0].Actions);
        Assert.Equal("zusammengefasst: Dokumente", detail.Files[1].Target);
        Assert.Contains("Wert „Abgleich“", detail.Registry[0].Target, StringComparison.Ordinal);
        Assert.Contains(detail.Facts, fact => fact.Label == "SHA-256" && fact.Value.Length == 64);
        Assert.Contains(detail.Facts, fact => fact.Label == "Elternprozess" && fact.Value.Contains("exakt", StringComparison.Ordinal));

        await _view.ReloadCommand.ExecuteAsync(null);
        Assert.Equal(2, _action.Count<ProcessDetailsRequest>());

        string? shown = null;
        _view.TimelineRequested += (_, path) => shown = path;
        _view.ShowInTimelineCommand.Execute(null);
        // Den Namen bildet die Zeitleiste selbst, damit er dem Sprachwechsel folgt.
        Assert.Equal(SampleData.LongPath, shown);
    }

    [Fact]
    public async Task Fehler_lassen_die_alte_Liste_stehen()
    {
        await _view.RefreshAsync();
        var count = _view.Rows.Count;
        _poll.Answer = (_, _) => Task.FromException<PipeResponse>(new RequestException(PipeError.Timeout));
        _action.Answer = (_, _) => Task.FromException<PipeResponse>(new RequestException(PipeError.NotFound));

        await _view.RefreshAsync();
        _view.Selected = _view.Rows[0];

        Assert.Equal(count, _view.Rows.Count);
        Assert.Contains("eingrenzen", _view.Message, StringComparison.Ordinal);
        Assert.Contains("nicht mehr vorhanden", _view.DetailMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fremde_Namen_werden_bereinigt()
    {
        await Load(SampleData.Process(1, null, "C:\\a‮b.exe"));

        Assert.Equal("a�b.exe", _view.Rows[0].Name);
    }

    [Fact]
    public async Task Tausend_Prozesse_bleiben_schnell()
    {
        var processes = Enumerable.Range(1, 1000)
            .Select(pid => SampleData.Process(pid, pid > 1 ? pid / 2 : null, $@"C:\p{pid % 7}.exe"))
            .ToArray();
        await Load(processes);
        var watch = System.Diagnostics.Stopwatch.StartNew();

        await Load(processes);
        _view.SearchText = "p3";
        _view.SearchText = "";

        Assert.Equal(1000, _view.Rows.Count);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(3), $"{watch.Elapsed}");
    }
}
