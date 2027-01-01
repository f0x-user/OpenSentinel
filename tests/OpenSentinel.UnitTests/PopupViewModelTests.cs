using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class PopupViewModelTests
{
    private readonly FakeClient _client = new();
    private readonly PopupViewModel _popup;

    public PopupViewModelTests() => _popup = new PopupViewModel(_client, new FixedTime());

    private static AlertSummary High(int number) => SampleData.Alert(number, RiskLevel.High);

    [Fact]
    public async Task Schwerste_zuerst_mit_Blaettern_und_Ziel()
    {
        await _popup.AddAsync([High(2), SampleData.Alert(3, RiskLevel.Critical)]);

        Assert.Equal((RiskLevel.Critical, "Warnung 1 von 2"), (_popup.Current!.Alert.Level, _popup.Position));
        Assert.Equal("ablage.beispiel.invalid (203.0.113.10:443)", _popup.Current.Target);
        Assert.False(_popup.PreviousCommand.CanExecute(null));

        _popup.NextCommand.Execute(null);
        Assert.Equal((RiskLevel.High, "Warnung 2 von 2"), (_popup.Current.Alert.Level, _popup.Position));
        Assert.False(_popup.NextCommand.CanExecute(null));

        _popup.PreviousCommand.Execute(null);
        Assert.Equal("Warnung 1 von 2", _popup.Position);
    }

    [Fact]
    public async Task Neue_schwerere_Warnung_verschiebt_die_Anzeige_nicht()
    {
        await _popup.AddAsync([High(1)]);
        var shown = _popup.Current;

        await _popup.AddAsync([SampleData.Alert(2, RiskLevel.Critical)]);

        Assert.Same(shown, _popup.Current);
        Assert.Equal("Warnung 2 von 2", _popup.Position);
    }

    [Fact]
    public async Task Hoechstens_20_merken_und_den_Rest_zaehlen()
    {
        await _popup.AddAsync(Enumerable.Range(1, 23).Select(High));

        Assert.Equal((PopupViewModel.Capacity, "Weitere Warnungen: 3"), (_popup.Count, _popup.Overflow));
    }

    [Fact]
    public async Task Verschwindet_nur_bei_Bestaetigung()
    {
        await _popup.AddAsync([High(1), High(2)]);

        // Fehlt eine Warnung in der Liste, bleibt sie stehen.
        await _popup.UpdateAsync([]);
        Assert.Equal(2, _popup.Count);

        await _popup.UpdateAsync([High(1) with { AcknowledgedUtc = SampleData.Now }]);
        Assert.Equal(High(2).Id, _popup.Current!.Alert.Summary.Id);

        await _popup.UpdateAsync([High(2) with { AcknowledgedUtc = SampleData.Now }]);
        Assert.False(_popup.HasItems);
        Assert.Null(_popup.Current);
    }

    [Fact]
    public async Task Spaeter_schliesst_ohne_zu_bestaetigen()
    {
        await _popup.AddAsync([High(1), High(2)]);

        _popup.LaterCommand.Execute(null);

        Assert.False(_popup.HasItems);
        Assert.Equal(0, _client.Count<AcknowledgeRequest>());
    }

    [Fact]
    public async Task Details_oeffnen_nimmt_nur_die_gezeigte_heraus()
    {
        var opened = new List<Guid>();
        _popup.DetailsRequested += opened.Add;
        await _popup.AddAsync([High(1), High(2)]);
        var first = _popup.Current!.Alert.Summary.Id;

        _popup.OpenDetailsCommand.Execute(null);

        Assert.Equal([first], opened);
        Assert.Equal(1, _popup.Count);
    }

    [Fact]
    public async Task Ohne_Ziel_steht_nicht_bekannt_und_wird_spaeter_nachgeladen()
    {
        _client.Answer = (_, _) => Task.FromException<PipeResponse>(new ConnectionException(ConnectionFailure.Broken));
        await _popup.AddAsync([High(2)]);
        Assert.Equal("nicht bekannt", _popup.Current!.Target);

        _client.Answer = (request, _) => Task.FromResult(SampleData.Answer(request));
        await _popup.UpdateAsync([High(2)]);

        Assert.NotEqual("nicht bekannt", _popup.Current.Target);
    }

    [Fact]
    public async Task Ohne_Ziel_in_den_Schritten_gilt_die_Beispieldatei()
    {
        var details = SampleData.Details(High(2).Id);
        _client.Answer = (_, _) => Task.FromResult<PipeResponse>(
            details with { Alert = details.Alert with { Steps = [details.Alert.Steps[0]] } });

        await _popup.AddAsync([High(2)]);

        Assert.EndsWith("Mietvertrag 2026.pdf", _popup.Current!.Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Strengere_Stufe_nimmt_heraus_ohne_zu_bestaetigen()
    {
        await _popup.AddAsync([High(1), SampleData.Alert(2, RiskLevel.Critical), High(3)]);
        _popup.NextCommand.Execute(null);

        _popup.RemoveBelow(RiskLevel.Critical);

        Assert.Equal((1, RiskLevel.Critical), (_popup.Count, _popup.Current!.Alert.Level));
        Assert.Equal(0, _client.Count<AcknowledgeRequest>());
    }

    [Fact]
    public async Task Strengere_Stufe_zaehlt_auch_die_ueberzaehligen_nicht_mehr()
    {
        await _popup.AddAsync(Enumerable.Range(1, 23).Select(High));

        _popup.RemoveBelow(RiskLevel.Critical);

        Assert.Equal((false, ""), (_popup.HasItems, _popup.Overflow));
    }

    [Fact]
    public async Task Ueberzaehlige_mit_gestiegener_Stufe_bleiben_gezaehlt()
    {
        await _popup.AddAsync(Enumerable.Range(1, 21).Select(High));

        // Nummer 21 ist die älteste und steht nicht mehr in der Liste.
        await _popup.UpdateAsync([SampleData.Alert(21, RiskLevel.Critical)]);
        _popup.RemoveBelow(RiskLevel.Critical);

        Assert.Equal("Weitere Warnungen: 1", _popup.Overflow);
    }
}
