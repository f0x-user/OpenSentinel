using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class TimelineViewModelTests
{
    private readonly FakeClient _client = new();
    private readonly TimelineViewModel _view;

    public TimelineViewModelTests() => _view = new TimelineViewModel(_client, new FixedTime());

    private TimelineRequest Sent => (TimelineRequest)_client.Requests[^1];

    private void Range(TimeRange range) => _view.SelectedRange = _view.Ranges.Single(option => option.Range == range);

    [Theory]
    [InlineData(TimeRange.QuarterHour, 15)]
    [InlineData(TimeRange.Hour, 60)]
    [InlineData(TimeRange.Day, 1440)]
    [InlineData(TimeRange.Week, 10080)]
    public async Task Feste_Zeitraeume(TimeRange range, int minutes)
    {
        Range(range);

        await _view.SearchAsync();

        Assert.Equal((SampleData.Now.AddMinutes(-minutes), SampleData.Now), (Sent.FromUtc, Sent.ToUtc));
        Assert.True(Sent.IsValid);
        Assert.Equal((TimelineViewModel.Limit, 9, null), (Sent.Limit, Sent.Kinds.Count, Sent.Search));
    }

    [Fact]
    public async Task Eigener_Zeitraum_in_Ortszeit_wird_UTC()
    {
        Assert.Equal("31.12.2026 13:00", _view.FromText);
        Range(TimeRange.Custom);
        _view.FromText = "30.12.2026 08:30";
        _view.ToText = "30.12.2026 09:00";
        _view.SearchText = "  beispiel  ";
        foreach (var kind in _view.Kinds.Where(kind => kind.Kind != TimelineKind.File))
        {
            kind.IsChecked = false;
        }

        await _view.SearchAsync();

        Assert.Equal(new DateTime(2026, 12, 30, 6, 30, 0, DateTimeKind.Utc), Sent.FromUtc);
        Assert.Equal(new DateTime(2026, 12, 30, 7, 1, 0, DateTimeKind.Utc).AddTicks(-1), Sent.ToUtc);
        Assert.Equal([TimelineKind.File], Sent.Kinds);
        Assert.Equal("beispiel", Sent.Search);
    }

    [Theory]
    [InlineData("gestern", "31.12.2026 12:00", "TT.MM.JJJJ")]
    [InlineData("31.12.1999 12:00", "31.12.2026 12:00", "TT.MM.JJJJ")]
    [InlineData("31.12.2026 12:00", "30.12.2026 12:00", "vor")]
    public async Task Ungueltige_Eingaben_werden_nicht_gesendet(string from, string to, string expected)
    {
        Range(TimeRange.Custom);
        _view.FromText = from;
        _view.ToText = to;

        await _view.SearchAsync();

        Assert.Empty(_client.Requests);
        Assert.Contains(expected, _view.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Vorschlag_fuer_von_bis_ist_aktuell_eigene_Eingaben_bleiben()
    {
        var time = new FixedTime();
        var view = new TimelineViewModel(_client, time);
        var custom = view.Ranges[^1];
        time.Now = time.Now.AddDays(1);

        view.SelectedRange = custom;
        Assert.Equal(("01.01.2027 13:00", "01.01.2027 14:00"), (view.FromText, view.ToText));

        view.FromText = "01.01.2027 09:00";
        view.SelectedRange = view.Ranges[0];
        time.Now = time.Now.AddHours(1);
        view.SelectedRange = custom;
        Assert.Equal("01.01.2027 09:00", view.FromText);
    }

    [Fact]
    public async Task Ohne_Art_keine_Anfrage()
    {
        foreach (var kind in _view.Kinds)
        {
            kind.IsChecked = false;
        }

        await _view.SearchAsync();

        Assert.Empty(_client.Requests);
    }

    [Fact]
    public async Task Zeigt_Treffer_und_Hinweis_bei_weiteren()
    {
        await _view.SearchAsync();

        Assert.Equal(7, _view.Rows.Count);
        Assert.Contains("Weitere Treffer", _view.Message, StringComparison.Ordinal);
        Assert.Equal(("Warnung (Kritisch)", "31.12.2026 13:59:00"), (_view.Rows[0].Kind, _view.Rows[0].Time));
        Assert.Equal("abgeleitet", _view.Rows[3].Attribution);
        Assert.Equal("", _view.Rows[6].Program);

        _client.Answer = (_, _) => Task.FromResult<PipeResponse>(new TimelineResponse([], false));
        await _view.SearchAsync();
        Assert.Equal("Keine Treffer.", _view.Message);
    }

    [Fact]
    public async Task Sprung_zur_Warnung()
    {
        Guid? opened = null;
        _view.AlertRequested += id => opened = id;
        await _view.SearchAsync();
        _view.Selected = _view.Rows[1];
        Assert.False(_view.OpenAlertCommand.CanExecute(null));

        _view.Selected = _view.Rows[0];
        _view.OpenAlertCommand.Execute(null);

        Assert.Equal(_view.Rows[0].AlertId, opened);
    }

    [Fact]
    public async Task Neue_Suche_bricht_die_alte_ab_und_verwirft_deren_Antwort()
    {
        var old = new TaskCompletionSource<PipeResponse>();
        var oldToken = CancellationToken.None;
        _client.Answer = (_, token) =>
        {
            oldToken = token;
            return old.Task;
        };
        var first = _view.SearchAsync();
        _client.Answer = (_, _) => Task.FromResult<PipeResponse>(new TimelineResponse([], false));

        await _view.SearchAsync();
        old.SetResult(SampleData.Timeline());
        await first;

        Assert.True(oldToken.IsCancellationRequested);
        Assert.Empty(_view.Rows);
        Assert.False(_view.IsLoading);
        Assert.Equal("Keine Treffer.", _view.Message);
    }

    [Fact]
    public async Task Abgebrochene_Suche_meldet_keinen_Fehler()
    {
        var old = new TaskCompletionSource<PipeResponse>();
        _client.Answer = (_, _) => old.Task;
        var first = _view.SearchAsync();
        _client.Answer = (request, _) => Task.FromResult(SampleData.Answer(request));
        await _view.SearchAsync();

        old.SetCanceled(TestContext.Current.CancellationToken);
        await first;

        Assert.Equal(7, _view.Rows.Count);
        Assert.Contains("Weitere Treffer", _view.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Prozessfilter_setzen_und_entfernen()
    {
        _view.SetProcess(SampleData.Key(4001), @"C:\Tools\a.exe");
        await _view.SearchAsync();
        Assert.Equal((SampleData.Key(4001), "a.exe (PID 4001)"), (Sent.Process, _view.ProcessName));

        _view.RemoveProcessCommand.Execute(null);

        Assert.False(_view.HasProcess);
        Assert.Null(Sent.Process);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("PID 4001")]
    public async Task Unbekanntes_Programm_nennt_die_Prozess_ID_nur_einmal(string? program)
    {
        var entry = SampleData.Timeline().Entries[0] with { Program = program };
        _client.Answer = (_, _) => Task.FromResult<PipeResponse>(new TimelineResponse([entry], false));
        _view.SetProcess(SampleData.Key(4001), null);

        await _view.SearchAsync();

        Assert.Equal(("PID 4001 (unbekannt)", "PID 4001 (unbekannt)"), (_view.ProcessName, _view.Rows[0].ProgramPath));
    }

    [Fact]
    public async Task Fehler_werden_angezeigt()
    {
        _client.Answer = (_, _) => Task.FromException<PipeResponse>(new RequestException(PipeError.Timeout));

        await _view.SearchAsync();

        Assert.Contains("eingrenzen", _view.Message, StringComparison.Ordinal);
        Assert.False(_view.IsLoading);
    }

    [Fact]
    public async Task Fremde_Texte_werden_bereinigt()
    {
        var entry = SampleData.Timeline().Entries[1] with
        {
            Target = OpenSentinel.Core.Text.LocalText.Literal("a\nb"),
            Detail = OpenSentinel.Core.Text.LocalText.Literal("c‮d"),
        };
        _client.Answer = (_, _) => Task.FromResult<PipeResponse>(new TimelineResponse([entry], false));

        await _view.SearchAsync();

        Assert.Equal(("a�b", "c�d"), (_view.Rows[0].Target, _view.Rows[0].Detail));
    }
}
