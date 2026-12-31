using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;

namespace OpenSentinel.UnitTests;

/// <summary>Alltägliche Abläufe: höchstens „niedrig“, meist gar keine Warnung.</summary>
public class FalsePositiveTests
{
    private const string Explorer = @"C:\Windows\explorer.exe";

    private static Scenario Learned() =>
        new(baseline: [new(BaselineKind.Start, "", "", Scenario.T0.AddDays(-30), Scenario.T0)]);

    private static void Quiet(Scenario scenario)
    {
        scenario.Evaluate(300);
        Assert.Empty(scenario.Alerts);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\1\MsMpEng.exe")]
    [InlineData(@"C:\Windows\System32\SearchProtocolHost.exe")]
    public void Browser_Virenscanner_und_Suchindex(string program)
    {
        var scenario = Learned();
        var process = scenario.Process(1, program, Sig.Valid);
        scenario.ReadDocuments(process, 1, 100);
        scenario.Send(process, 20, 50_000_000);

        Quiet(scenario);
    }

    [Fact]
    public void Packen_mit_7Zip_und_Hochladen_im_Browser()
    {
        var scenario = Learned();
        var explorer = scenario.Process(1, Explorer, Sig.Valid);
        var zip = scenario.Process(2, @"C:\Program Files\7-Zip\7zG.exe", Sig.Unsigned, explorer, 1);
        var browser = scenario.Process(3, @"C:\Program Files\Mozilla Firefox\firefox.exe", Sig.Valid, explorer, 2);
        scenario.ReadDocuments(zip, 5, 40);
        scenario.Write(zip, 10);
        scenario.Read(browser, 20, Scenario.Zip, FileCategory.Archive);
        scenario.Send(browser, 25, 20_000_000, host: "drive.example");

        Quiet(scenario);
    }

    [Theory]
    [InlineData(Scenario.User + @"\AppData\Local\Cloud\cloudsync.exe")]
    [InlineData(Scenario.User + @"\AppData\Local\Microsoft\OneDrive\OneDrive.exe")]
    public void Signierter_Cloud_Sync(string program)
    {
        var scenario = new Scenario(baseline:
        [
            new(BaselineKind.Start, "", "", Scenario.T0.AddDays(-30), Scenario.T0),
            new(BaselineKind.Program, program, "H-" + program, Scenario.T0.AddDays(-30), Scenario.T0),
        ]);
        var sync = scenario.Process(2, program, Sig.Valid, scenario.Process(1, Explorer, Sig.Valid), 1);
        scenario.ReadDocuments(sync, 5, 80);
        scenario.Send(sync, 20, 30_000_000, host: "sync.example");
        scenario.Autostart(sync, 25);

        Quiet(scenario);
    }

    [Fact]
    public void OneDrive_nach_Aktualisierung_ohne_Datenzugriff()
    {
        const string Program = Scenario.User + @"\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        var scenario = new Scenario(baseline:
        [
            new(BaselineKind.Start, "", "", Scenario.T0.AddDays(-30), Scenario.T0),
            new(BaselineKind.Program, Program, "alt", Scenario.T0.AddDays(-30), Scenario.T0),
        ]);
        var sync = scenario.Process(1, Program, Sig.Valid);
        scenario.Send(sync, 20, 30_000_000, host: "sync.example");
        scenario.Autostart(sync, 25);

        scenario.Evaluate(300);

        Assert.All(scenario.Alerts.Values, alert => Assert.InRange(alert.Level, RiskLevel.Information, RiskLevel.Low));
    }

    [Fact]
    public void Compiler_mit_vielen_Kindprozessen_und_erzeugtem_Programm()
    {
        var scenario = new Scenario();
        var explorer = scenario.Process(1, Explorer, Sig.Valid);
        var build = scenario.Process(2, @"C:\Program Files\dotnet\msbuild.exe", Sig.Valid, explorer, 1);
        for (var i = 0; i < 200; i++)
        {
            var compiler = scenario.Process(100 + i, @"C:\Program Files\dotnet\csc.exe", Sig.Valid, build, 2 + (i * 0.01));
            scenario.Read(compiler, 5, $@"{Scenario.User}\src\f{i}.cs", FileCategory.Other);
            scenario.Write(compiler, 6, $@"{Scenario.User}\src\obj\f{i}.dll", FileCategory.Other);
        }

        var generated = scenario.Process(3, Scenario.User + @"\src\bin\app.exe", Sig.Unsigned, build, 10);
        scenario.Process(4, @"C:\Windows\System32\cmd.exe", Sig.Valid, generated, 11);

        Quiet(scenario);
    }

    [Fact]
    public void Installer_mit_Autostart_hoechstens_mittel()
    {
        var scenario = Learned();
        var explorer = scenario.Process(1, Explorer, Sig.Valid);
        var setup = scenario.Process(2, Scenario.User + @"\Downloads\setup.exe", Sig.Unsigned, explorer, 1);
        scenario.Write(setup, 5, Scenario.User + @"\AppData\Local\app\app.zip");
        scenario.Module(setup, 6, Scenario.User + @"\Downloads\version.dll");
        scenario.Autostart(setup, 10);

        scenario.Evaluate(300);

        Assert.All(scenario.Alerts.Values, alert => Assert.InRange(alert.Level, RiskLevel.Information, RiskLevel.Medium));
    }

    // Wie im Probelauf von Phase 5: Dokumente packen, danach sendet dotnet im selben Prozessbaum Telemetrie.
    // Die Warnung bleibt, weil eine Übergabe zwischen den Prozessen unsichtbar wäre, aber ohne Benachrichtigung.
    [Theory]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", 11_000, false, false, RiskLevel.Low)]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", 11_000, true, false, RiskLevel.Medium)]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", 2_000_000, false, false, RiskLevel.Medium)]
    [InlineData(@"C:\Windows\System32\OpenSSH\ssh.exe", 11_000, false, false, RiskLevel.Medium)]
    [InlineData(@"C:\Program Files\Anbieter\sender.exe", 11_000, false, false, RiskLevel.Medium)]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", 11_000, false, true, RiskLevel.High)]
    public void Kleine_Sendung_nach_dem_Packen(string sender, long sent, bool readsArchive, bool unfamiliar, RiskLevel expected)
    {
        var scenario = new Scenario();
        var shell = unfamiliar
            ? scenario.Process(1, Scenario.User + @"\packer.exe")
            : scenario.Process(1, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Sig.Valid);
        scenario.ReadDocuments(shell, 5, 25);
        scenario.Write(shell, 8);
        var child = scenario.Process(2, sender, Sig.Valid, shell, 20);
        if (readsArchive)
        {
            scenario.Read(child, 21, Scenario.Zip, FileCategory.Archive);
        }

        scenario.Send(child, 30, sent, host: "ziel.example");

        var alert = scenario.Single(300);

        Assert.Equal(expected, alert.Level);
        Assert.Contains(IndicatorKind.UploadAfterRead, Scenario.Indicators(alert));
    }

    [Fact]
    public void Git_Push_mit_vielen_Markdown_Dateien()
    {
        var scenario = Learned();
        var explorer = scenario.Process(1, Explorer, Sig.Valid);
        var bash = scenario.Process(2, @"C:\Program Files\Git\bin\bash.exe", Sig.Valid, explorer, 1);
        var git = scenario.Process(3, @"C:\Program Files\Git\cmd\git.exe", Sig.Valid, bash, 2);
        var ssh = scenario.Process(4, @"C:\Program Files\Git\usr\bin\ssh.exe", Sig.Valid, git, 3);
        scenario.ReadDocuments(git, 5, 100, Scenario.User + @"\repo");
        scenario.Read(ssh, 16, Scenario.User + @"\.ssh\id_ed25519", FileCategory.Credential);
        scenario.Send(ssh, 20, 2_000_000, host: "github.com");

        // bash ist ein Interpreter: Ohne bekannten Stand gilt er als neu.
        scenario.Evaluate(300);
        Assert.All(scenario.Alerts.Values, alert => Assert.InRange(alert.Level, RiskLevel.Information, RiskLevel.Low));
    }
}
