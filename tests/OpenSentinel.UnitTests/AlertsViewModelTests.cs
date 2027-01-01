using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class AlertsViewModelTests
{
    private static readonly AlertSummary Critical = SampleData.Alert(1, RiskLevel.Critical);

    private readonly FakeClient _client = new();
    private readonly AlertsViewModel _view;

    public AlertsViewModelTests()
    {
        _view = new AlertsViewModel(_client, new FixedTime());
        _view.SetAlerts(new AlertsResponse("1", SampleData.Alerts(), false));
    }

    [Fact]
    public void Filtert_nach_Stufe_Status_und_Text()
    {
        Assert.Equal(5, _view.Items.Count);

        _view.OnlyOpen = true;
        Assert.Equal(4, _view.Items.Count);

        _view.SearchText = "packer";
        Assert.Equal(RiskLevel.High, Assert.Single(_view.Items).Level);

        _view.SearchText = "";
        _view.SelectedFilter = _view.Filters.Single(filter => filter.Level == RiskLevel.Medium);
        Assert.Equal(RiskLevel.Medium, Assert.Single(_view.Items).Level);
    }

    [Fact]
    public void Auswahl_laedt_Einzelheiten_und_bleibt_beim_neuen_Stand()
    {
        _view.Selected = _view.Items[0];

        var detail = _view.Detail!;
        Assert.Equal(("Kritisch", "Mittel"), (detail.LevelText, detail.Certainty));
        Assert.Contains("(PID 4001)", detail.Program, StringComparison.Ordinal);
        Assert.Equal(["Beobachtet", "Abgeleitet", "Hypothese"], detail.Steps.Select(step => step.Kind));
        Assert.Contains("insgesamt 57", detail.Steps[0].Files, StringComparison.Ordinal);
        Assert.Equal("17,9 MB (18.734.112 Bytes)", detail.Steps[1].Bytes);
        Assert.True(detail.HasCaveats);

        _view.SetAlerts(new AlertsResponse("2", SampleData.Alerts(), false));
        Assert.Equal(Critical.Id, _view.Selected!.Summary.Id);
        Assert.Equal(1, _client.Count<AlertDetailsRequest>());

        // Die gewählte Warnung hat sich geändert.
        _view.SetAlerts(new AlertsResponse("3", [Critical with { LastUtc = SampleData.Now }], true));
        Assert.Equal(2, _client.Count<AlertDetailsRequest>());
        Assert.Contains("ältere", _view.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bestaetigen_nennt_die_gezeigte_Stufe()
    {
        var acknowledged = 0;
        _view.Acknowledged += () => acknowledged++;
        Assert.False(_view.AcknowledgeCommand.CanExecute(null));
        _view.Show(Critical.Id);
        _client.Answer = (request, _) => Task.FromResult<PipeResponse>(request is AlertDetailsRequest alert
            ? SampleData.Details(alert.Id, SampleData.Now)
            : new AcknowledgeResponse(true));

        await _view.AcknowledgeCommand.ExecuteAsync(null);

        var sent = Assert.Single(_client.Requests.OfType<AcknowledgeRequest>());
        Assert.Equal((Critical.Id, RiskLevel.Critical), (sent.Id, sent.Level));
        Assert.Equal(1, acknowledged);
        Assert.True(_view.Detail!.IsAcknowledged);
        Assert.Equal("", _view.Message);
        Assert.False(_view.AcknowledgeCommand.CanExecute(null));
    }

    [Fact]
    public async Task Abgelehnte_Bestaetigung_meldet_die_Aenderung_und_laedt_neu()
    {
        _view.Show(Critical.Id);
        _client.Answer = (request, _) => Task.FromResult<PipeResponse>(request is AlertDetailsRequest alert
            ? SampleData.Details(alert.Id)
            : new AcknowledgeResponse(false));

        await _view.AcknowledgeCommand.ExecuteAsync(null);

        Assert.Contains("Die Warnung hat sich geändert", _view.Message, StringComparison.Ordinal);
        Assert.Equal(2, _client.Count<AlertDetailsRequest>());
    }

    [Fact]
    public async Task Fehler_beim_Laden_und_Bestaetigen_werden_angezeigt()
    {
        _view.Show(Critical.Id);
        _client.Answer = (_, _) => Task.FromException<PipeResponse>(new ConnectionException(ConnectionFailure.Broken));

        await _view.AcknowledgeCommand.ExecuteAsync(null);
        Assert.Contains("abgebrochen", _view.Message, StringComparison.Ordinal);

        _view.Selected = _view.Items[1];
        Assert.Null(_view.Detail);
        Assert.Contains("abgebrochen", _view.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Spaete_Antwort_zu_einer_frueheren_Auswahl_wird_verworfen()
    {
        var first = new TaskCompletionSource<PipeResponse>();
        _client.Answer = (request, _) => ((AlertDetailsRequest)request).Id == Critical.Id
            ? first.Task
            : Task.FromResult<PipeResponse>(SampleData.Details(((AlertDetailsRequest)request).Id));

        _view.Selected = _view.Items[0];
        _view.Selected = _view.Items[1];
        first.SetResult(SampleData.Details(Critical.Id));

        Assert.Equal(_view.Items[1].Summary.Id, _view.Detail!.Id);
    }

    [Fact]
    public void Fremde_Texte_werden_bereinigt()
    {
        _view.SetAlerts(new AlertsResponse(
            "2", [SampleData.Alert(1, RiskLevel.High, title: "a‮b", program: "C:\\x\ny.exe")], false));

        Assert.Equal(("a�b", "x�y.exe"), (_view.Items[0].Title, _view.Items[0].Program));
    }

    [Fact]
    public void Unbekanntes_Programm_nennt_die_Prozess_ID_nur_einmal()
    {
        var details = SampleData.Details(Critical.Id);
        var unnamed = DisplayText.UnnamedProgram(details.Alert.Process.ProcessId);
        var response = details with
        {
            Alert = details.Alert with
            {
                Program = unnamed,
                Steps = [details.Alert.Steps[0] with { Program = unnamed, Process = details.Alert.Process }],
            },
        };

        var detail = AlertDetail.From(response, new FixedTime(), new Localizer());

        Assert.Equal(("PID 4001 (unbekannt)", "PID 4001 (unbekannt)"), (detail.Program, detail.Steps[0].Program));
    }

    [Fact]
    public void Ein_Byte_und_eine_Warnung_stehen_in_der_Einzahl()
    {
        var details = SampleData.Details(Critical.Id);
        var response = details with { Alert = details.Alert with { Steps = [details.Alert.Steps[0] with { Bytes = 1 }] } };

        _view.SetAlerts(new AlertsResponse("2", [Critical], false));

        Assert.Equal("1 Warnung", _view.Summary);
        Assert.EndsWith("(1 Byte)", AlertDetail.From(response, new FixedTime(), new Localizer()).Steps[0].Bytes, StringComparison.Ordinal);
    }
}
