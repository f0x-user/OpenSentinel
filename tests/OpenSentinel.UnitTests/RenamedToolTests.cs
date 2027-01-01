using OpenSentinel.Analysis;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using K = OpenSentinel.Core.Alerts.IndicatorKind;

namespace OpenSentinel.UnitTests;

/// <summary>Umbenannte, gültig signierte Werkzeuge bleiben Werkzeuge.</summary>
public class RenamedToolTests
{
    private const string Stealer = Scenario.User + @"\Downloads\tool.exe";
    private const string Renamed = Scenario.User + @"\Downloads\helfer.exe";

    private static ProgramRole Classify(string path, string? originalName, Sig sig = Sig.Valid) =>
        ProgramClassifier.Classify(Scenario.Info(1, path, sig, originalName: originalName), Scenario.Settings);

    [Theory]
    [InlineData("PowerShell.EXE", ProgramRole.Tool)]
    [InlineData("PowerShell.EXE.MUI", ProgramRole.Tool)]
    [InlineData("Cmd.Exe", ProgramRole.Tool)]
    [InlineData("bsdtar", ProgramRole.Tool)]
    [InlineData("pwsh.dll", ProgramRole.Tool)]
    [InlineData("where.exe", ProgramRole.Trusted)]
    [InlineData(null, ProgramRole.Trusted)]
    public void Der_urspruengliche_Name_macht_zum_Werkzeug(string? originalName, ProgramRole expected) =>
        Assert.Equal(expected, Classify(Renamed, originalName));

    [Fact]
    public void Ohne_gueltige_Signatur_zaehlt_der_urspruengliche_Name_nicht()
    {
        var info = Scenario.Info(1, Renamed, Sig.Pending) with
        {
            Inspection = new FileInspection("H", SignatureStatus.NotSigned, null, null, true, "powershell.exe"),
        };

        Assert.Equal(ProgramRole.Unfamiliar, ProgramClassifier.Classify(info, Scenario.Settings));
    }

    [Fact]
    public void Umbenannte_PowerShell_trennt_die_Kette_nicht_und_der_kodierte_Befehl_wird_erkannt()
    {
        var scenario = new Scenario();
        var stealer = scenario.Process(1, Stealer);
        var shell = scenario.Process(
            2, Renamed, Sig.Valid, stealer, 1, "helfer.exe -enc SQBFAFgA", originalName: "PowerShell.EXE.MUI");
        var child = scenario.Process(3, Stealer, parent: shell, created: 2);
        scenario.ReadDocuments(stealer, 3, 25);
        scenario.Write(stealer, 5);
        scenario.Read(child, 6, Scenario.Zip, Core.Activity.FileCategory.Archive);
        scenario.Send(child, 8, 100_000);

        var alert = scenario.Single();

        var found = Scenario.Indicators(alert);
        Assert.Contains(K.HiddenCommand, found);
        Assert.Contains(K.InterpreterFromUnfamiliar, found);
        Assert.Contains(K.UploadAfterRead, found);
        var step = Assert.Single(alert.Steps, step => step.Indicator == K.HiddenCommand);
        Assert.Contains("(umbenanntes Werkzeug powershell)", step.Text.De(), StringComparison.Ordinal);
        Assert.DoesNotContain(
            alert.Steps.Where(step => step.Process?.ProcessId == 1),
            step => step.Text.De().Contains("umbenannt", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(Scenario.User + @"\Downloads\powershell.exe")]
    public void Unveraenderter_oder_geschuetzter_Name_wird_nicht_als_umbenannt_genannt(string path)
    {
        var scenario = new Scenario();
        var stealer = scenario.Process(1, Stealer);
        scenario.Process(2, path, Sig.Valid, stealer, 1, "powershell -enc AAAA", originalName: "PowerShell.EXE");
        scenario.Autostart(stealer, 2);

        var alert = scenario.Single();

        Assert.Contains(K.HiddenCommand, Scenario.Indicators(alert));
        Assert.DoesNotContain(alert.Steps, step => step.Text.De().Contains("umbenannt", StringComparison.Ordinal));
    }

    [Fact]
    public void Umbenanntes_rundll32_zaehlt_bei_Modulen_aus_Benutzerordnern()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Renamed, Sig.Valid, originalName: "RUNDLL32.EXE");
        scenario.Module(process, 1, Scenario.User + @"\AppData\x\nutzlast.dll");
        scenario.Autostart(scenario.Process(2, Stealer, parent: process, created: 1), 2);

        scenario.Evaluate(30);

        Assert.Contains(K.UnusualModule, scenario.Alerts.Values.SelectMany(Scenario.Indicators));
    }
}
