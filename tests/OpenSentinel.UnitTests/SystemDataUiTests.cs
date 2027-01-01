using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

/// <summary>Anzeige der Computerdaten: Fundstellen sind weder Dateien noch ein Ziel.</summary>
public class SystemDataUiTests
{
    private static AlertDetailsResponse Details(params AlertStep[] steps)
    {
        var details = SampleData.Details(SampleData.Alert(2, RiskLevel.High).Id);
        return details with { Alert = details.Alert with { Steps = steps } };
    }

    private static AlertStep Step(IndicatorKind indicator, int count, params string[] files) => new(
        SampleData.Now, StatementKind.Observation, indicator, 20, SampleData.Key(1), @"C:\a.exe", LocalText.Literal("Text"), files, count, null,
        null, AttributionQuality.Exact);

    [Fact]
    public void Fundstellen_werden_so_beschriftet()
    {
        var view = AlertDetail.From(
            Details(
                Step(IndicatorKind.SystemProfiling, 30, "WMI: Win32_Tpm"),
                Step(IndicatorKind.SystemDataStored, 2, @"C:\Users\a\bericht.txt")),
            new FixedTime(), new Localizer());

        Assert.Equal(("Fundstellen", "Dateien"), (view.Steps[0].FilesLabel, view.Steps[1].FilesLabel));
        Assert.Equal("WMI: Win32_Tpm\n(insgesamt 30)", view.Steps[0].Files);
        Assert.EndsWith("(insgesamt 2 Dateien)", view.Steps[1].Files, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fundstellen_sind_im_Popup_kein_Ziel()
    {
        var client = new FakeClient
        {
            Answer = (_, _) => Task.FromResult<PipeResponse>(Details(
                Step(IndicatorKind.SystemProfiling, 1, "WMI: Win32_Tpm"),
                Step(IndicatorKind.SystemDataStored, 1, @"C:\Users\a\bericht.txt"))),
        };
        var popup = new PopupViewModel(client, new FixedTime());

        await popup.AddAsync([SampleData.Alert(2, RiskLevel.High)]);

        Assert.Equal(@"C:\Users\a\bericht.txt", popup.Current!.Target);
    }

    [Fact]
    public void Die_Quelle_WMI_hat_einen_Namen() => Assert.Equal("WMI-Abfragen", OverviewViewModel.SourceName(GapSource.Wmi, new Localizer()));
}
