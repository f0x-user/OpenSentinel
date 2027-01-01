using System.Diagnostics;
using System.Globalization;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using K = OpenSentinel.Core.Alerts.IndicatorKind;

namespace OpenSentinel.UnitTests;

/// <summary>Vergleich je Programm vor und nach einem Update.</summary>
[Collection(AllocationTests.Name)]
public class ProgramComparisonTests
{
    // Im Programmordner: Dort bewertet die Bewertung je Vorgang nichts, und nur der Vergleich meldet.
    private const string Folder = @"C:\Program Files\Chat";
    private const string App = Folder + @"\app-1.0.9\chat.exe";
    private const string Updated = Folder + @"\app-1.0.10\chat.exe";
    private const string Installed = @"C:\Program Files\Editor\editor.exe";
    private const string InProfile = Scenario.User + @"\AppData\Local\Chat\app-1.0.9\chat.exe";
    private const string System32 = @"C:\Windows\System32\";
    private const string Cookies = Scenario.User + @"\AppData\Local\Google\Chrome\User Data\Default\Cookies";

    private static readonly string Key = ProgramPath.Key(App);

    // Nach dem Start des Analyzers geschrieben, also nach T0.
    private static BaselineEntry Entry(BaselineKind kind, string target, double days, string? key = null) =>
        new(kind, key ?? Key, target, Scenario.T0.AddDays(-days), Scenario.T0.AddDays(-days));

    /// <summary>Ein seit 40 Tagen bekanntes Programm, dessen Programmdateien beider Versionen gemerkt sind.</summary>
    private static Scenario Known(params BaselineEntry[] more) => new(baseline: [.. History, .. more]);

    private static BaselineEntry[] History =>
    [
        Entry(BaselineKind.KnownProgram, "", 40), Entry(BaselineKind.ProgramFile, Hash(App), 40),
        Entry(BaselineKind.ProgramFile, Hash(Updated), 40),
    ];

    // Der Hash, den Scenario für eine Datei liefert.
    private static string Hash(string path) => ("H-" + path).ToLowerInvariant();

    private static void Update(Scenario scenario, double at = 1, string path = Folder + @"\app-1.0.10\resources\app.asar") =>
        scenario.Analyzer.ObserveFile(
            null, Scenario.At(at), Scenario.At(at), path, "", FileCategory.Other, new FileCounters { Writes = 1 },
            AttributionQuality.Unknown);

    private static ProcessInfo Run(Scenario scenario, string path = App, int pid = 1, double created = 2) =>
        scenario.Process(pid, path, Sig.Valid, created: created);

    private static Alert Level(Scenario scenario, RiskLevel level, double at = 30)
    {
        var alert = scenario.Single(at);
        Assert.Equal(level, alert.Level);
        return alert;
    }

    private static string Reason(Alert alert) => alert.Reason.De();

    [Theory]
    [InlineData(InProfile, @"c:\users\a\appdata\local\chat\app-*\chat.exe")]
    [InlineData(Updated, @"c:\program files\chat\app-*\chat.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\Claude_1.2.3.4_x64__ab\app\Claude.exe", @"c:\program files\windowsapps\claude_*_x64__ab\app\claude.exe")]
    [InlineData(@"C:\x\v2\tool-1.5.exe", @"c:\x\v2\tool-1.5.exe")]
    [InlineData(@"C:\x\1..2\3.\a.exe", @"c:\x\1..2\3.\a.exe")]
    public void Versionsnummern_in_Ordnern_werden_ersetzt(string path, string key) => Assert.Equal(key, ProgramPath.Key(path));

    [Theory]
    [InlineData(@"c:", true)]
    [InlineData(@"c:\program files", true)]
    [InlineData(@"c:\users\a", true)]
    [InlineData(@"c:\users\a\downloads", true)]
    [InlineData(@"c:\users\a\desktop", true)]
    [InlineData(@"c:\users\a\documents", true)]
    [InlineData(@"c:\users\a\appdata\local", true)]
    [InlineData(@"c:\users\a\appdata\local\temp", true)]
    [InlineData(@"c:\users\a\appdata\local\chat", false)]
    [InlineData(@"c:\program files\chat", false)]
    [InlineData(@"d:\tools", false)]
    public void Geteilte_Ordner_sind_kein_Programmordner(string folder, bool shared) =>
        Assert.Equal(shared, ProgramPath.IsShared(folder, Scenario.Settings));

    [Theory]
    [InlineData("a.b.example.com", "example.com")]
    [InlineData("Example.COM.", "example.com")]
    [InlineData("www.bbc.co.uk", "bbc.co.uk")]
    [InlineData("x.example.com.au", "example.com.au")]
    [InlineData("www.example.de", "example.de")]
    [InlineData("a.kunde.github.io", "kunde.github.io")]
    [InlineData("x.kunde.blob.core.windows.net", "kunde.blob.core.windows.net")]
    [InlineData("github.io", "github.io")]
    [InlineData("a.notgithub.io", "notgithub.io")]
    [InlineData("localhost", "localhost")]
    [InlineData("a.westeurope.cloudapp.azure.com", "a.westeurope.cloudapp.azure.com")]
    [InlineData("b.westeurope.cloudapp.azure.com", "b.westeurope.cloudapp.azure.com")]
    [InlineData("a-x1.westeurope-01.azurewebsites.net", "a-x1.westeurope-01.azurewebsites.net")]
    [InlineData("a.eu.ngrok.io", "a.eu.ngrok.io")]
    [InlineData("kunde.s3.eu-central-1.amazonaws.com", "kunde.s3.eu-central-1.amazonaws.com")]
    [InlineData("93.184.216.34", DestinationName.Unnamed)]
    [InlineData("2606:2800:220:1::1", DestinationName.Unnamed)]
    public void Ziele_werden_gekuerzt(string target, string expected) => Assert.Equal(expected, DestinationName.Shorten(target));

    [Fact]
    public void Computerdaten_neu_nach_Update_ist_mittel()
    {
        var scenario = Known();
        Update(scenario);
        scenario.Profile(Run(scenario, Updated), 3);

        var alert = Level(scenario, RiskLevel.Medium);

        Assert.Equal("Neues Verhalten nach einem Update", alert.Title.De());
        Assert.Contains("erstmals diese Computerdaten", Reason(alert), StringComparison.Ordinal);
        Assert.Contains(alert.Steps, step => step.Indicator is null && step.TimeUtc == Scenario.At(1));
        Assert.Contains(alert.Caveats, caveat => caveat.De() == "Eine neue Funktion des Programms sieht genauso aus.");
    }

    [Fact]
    public void Nur_eine_neue_Art_nach_Update_ist_Information()
    {
        var kinds = new[] { SystemDataKind.Processor, SystemDataKind.Tpm, SystemDataKind.Users };
        var scenario = Known([.. kinds.Select(kind =>
            Entry(BaselineKind.ProgramSystemData, ((int)kind).ToString(CultureInfo.InvariantCulture), 20))]);
        Update(scenario);
        scenario.Profile(Run(scenario, Updated), 3);

        Level(scenario, RiskLevel.Information);
    }

    [Fact]
    public void Zugangsdaten_neu_nach_Update_ist_mittel()
    {
        var scenario = Known();
        Update(scenario);
        scenario.Read(Run(scenario, Updated), 3, Cookies, FileCategory.Credential);

        var alert = Level(scenario, RiskLevel.Medium);

        Assert.Equal([K.CredentialAccess], Scenario.Indicators(alert));
    }

    [Fact]
    public void Viele_Dateien_und_neues_Ziel_nach_Update_ist_mittel()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        scenario.ReadDocuments(app, 3, 30);
        scenario.Send(app, 10, 5000, host: "upload.neu.example");

        var alert = Level(scenario, RiskLevel.Medium);

        Assert.Equal([K.ManyPersonalFiles, K.NewDestination], Scenario.Indicators(alert));
        Assert.Equal("upload.neu.example", Assert.Single(alert.Steps, step => step.Indicator == K.NewDestination).Target);
    }

    [Fact]
    public void Nur_neues_Ziel_nach_Update_ist_niedrig()
    {
        var scenario = Known();
        Update(scenario);
        scenario.Send(Run(scenario, Updated), 3, 5000, host: "neu.example");

        var alert = Level(scenario, RiskLevel.Low);

        Assert.Contains("neu.example", Reason(alert), StringComparison.Ordinal);
    }

    [Fact]
    public void Nur_viele_Dateien_neu_nach_Update_ist_niedrig()
    {
        var scenario = Known();
        Update(scenario);
        scenario.ReadDocuments(Run(scenario, Updated), 3, 30);

        Level(scenario, RiskLevel.Low);
    }

    [Fact]
    public void Ohne_Update_sind_neue_Computerdaten_niedrig()
    {
        var scenario = Known();
        scenario.Profile(Run(scenario), 3);

        var alert = Level(scenario, RiskLevel.Low);

        Assert.Equal("Computerdaten ausgelesen", alert.Title.De());
        Assert.Contains("Vergleich ist nicht möglich", Reason(alert), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Ohne_Update_sind_Zugangsdaten_und_Dateien_Information(bool credentials, bool files)
    {
        var scenario = Known();
        var app = Run(scenario);
        if (credentials)
        {
            scenario.Read(app, 3, Cookies, FileCategory.Credential);
        }

        if (files)
        {
            scenario.ReadDocuments(app, 3, 30);
        }

        scenario.Send(app, 10, 5000, host: "irgendwo.example");

        var alert = Level(scenario, RiskLevel.Information);

        Assert.DoesNotContain(K.NewDestination, Scenario.Indicators(alert));
    }

    [Fact]
    public void Ziele_allein_ohne_Update_ergeben_nichts()
    {
        var scenario = Known();
        scenario.Send(Run(scenario), 3, 5000, host: "irgendwo.example");

        scenario.Evaluate(30);

        Assert.Empty(scenario.Alerts);
    }

    [Fact]
    public void Empfangen_ohne_Senden_ist_kein_Ziel()
    {
        var scenario = Known();
        Update(scenario);
        scenario.Send(Run(scenario, Updated), 3, 0, host: "neu.example", received: 5000);

        scenario.Evaluate(30);

        Assert.Empty(scenario.Alerts);
    }

    [Theory]
    [InlineData(Folder + @"\app-1.0.10\modules\x\y.node")]
    [InlineData(Folder + @"\app-1.0.9\helper.DLL")]
    [InlineData(Folder + @"\app-2.0.0\chat.exe")]
    public void Update_durch_Bibliothek_im_Ordner_oder_darunter(string written)
    {
        var scenario = Known();
        Update(scenario, path: written);
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, RiskLevel.Medium);
    }

    [Theory]
    [InlineData(Folder + @"\app-1.0.10\notizen.txt")]
    [InlineData(@"C:\Program Files\fremd.dll")]
    [InlineData(@"C:\Program Files\Chat2\x.dll")]
    public void Andere_Dateien_sind_kein_Update(string written)
    {
        var scenario = Known();
        Update(scenario, path: written);
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, RiskLevel.Information);
    }

    [Fact]
    public void Update_durch_Umbenennen()
    {
        var scenario = Known();
        scenario.Analyzer.ObserveFile(
            null, Scenario.At(1), Scenario.At(1), Folder + @"\app-1.0.9\neu.tmp", Folder + @"\app-1.0.9\neu.dll", FileCategory.Other,
            new FileCounters { Renames = 1 }, AttributionQuality.Unknown);
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, RiskLevel.Medium);
    }

    [Fact]
    public void Update_durch_neuen_Hash_der_Programmdatei()
    {
        var same = Known();
        same.Read(Run(same), 3, Cookies, FileCategory.Credential);

        Level(same, RiskLevel.Information);

        var changed = new Scenario(baseline:
            [Entry(BaselineKind.KnownProgram, "", 40), Entry(BaselineKind.ProgramFile, Hash(App), 40)]);
        changed.Read(Run(changed, Updated), 3, Cookies, FileCategory.Credential);

        Level(changed, RiskLevel.Medium);
    }

    [Fact]
    public void Erster_Hash_ist_kein_Update()
    {
        var scenario = new Scenario(baseline: [Entry(BaselineKind.KnownProgram, "", 40)]);
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, RiskLevel.Information);
    }

    [Fact]
    public void Zweites_Update_kurz_nach_dem_Auftreten_macht_das_Merkmal_nicht_bekannt()
    {
        var scenario = Known();
        Update(scenario, 1);
        var app = Run(scenario, Updated);
        scenario.Read(app, 3, Cookies, FileCategory.Credential);
        Update(scenario, 4);

        Level(scenario, RiskLevel.Medium);

        // Auch ein Update an einem späteren Tag ändert daran nichts.
        var later = Known(
            Entry(BaselineKind.ProgramUpdate, "2026-05-31", 0.9),
            Entry(BaselineKind.ProgramCredentials, "", 0.5));
        Update(later, 1);
        later.Read(Run(later, Updated), 3, Cookies, FileCategory.Credential);

        Level(later, RiskLevel.Medium);
    }

    [Fact]
    public void Weniger_als_24_Stunden_bekannt_ist_nicht_vergleichbar()
    {
        var scenario = new Scenario(baseline: [Entry(BaselineKind.KnownProgram, "", 0.5)]);
        Update(scenario);
        scenario.Read(Run(scenario, Updated), 3, Cookies, FileCategory.Credential);

        Level(scenario, RiskLevel.Information);
    }

    [Theory]
    [InlineData(29, RiskLevel.Medium)]
    [InlineData(31, RiskLevel.Information)]
    public void Update_zaehlt_hoechstens_30_Tage(double days, RiskLevel expected)
    {
        var scenario = Known(Entry(BaselineKind.ProgramUpdate, "2026-05-01", days));
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, expected);
    }

    [Theory]
    [InlineData(0.9, RiskLevel.Medium)]
    [InlineData(1.1, RiskLevel.Information)]
    public void Nach_24_Stunden_ist_das_Merkmal_bekannt(double days, RiskLevel expected)
    {
        var scenario = Known(
            Entry(BaselineKind.ProgramUpdate, "2026-05-20", 12), Entry(BaselineKind.ProgramCredentials, "", days));
        scenario.Read(Run(scenario), 3, Cookies, FileCategory.Credential);

        Level(scenario, expected);
    }

    [Fact]
    public void Unsichere_Zuordnung_ist_hoechstens_niedrig()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        scenario.Analyzer.ObserveFile(
            app.Key, Scenario.At(3), Scenario.At(3), Cookies, "", FileCategory.Credential, new FileCounters { Reads = 1 },
            AttributionQuality.Unknown);

        Level(scenario, RiskLevel.Low);
    }

    [Fact]
    public void Arten_ueber_mehrere_Prozesse_zaehlen_zusammen()
    {
        var scenario = Known();
        Update(scenario);
        var first = Run(scenario, Updated);
        var second = Run(scenario, Updated, 2);
        scenario.RegistryRead(first, 3, Scenario.CpuKey);
        scenario.RegistryRead(first, 4, Scenario.TpmKey);
        scenario.RegistryRead(second, 5, Scenario.UsersKey);
        scenario.RegistryRead(second, 6, Scenario.NetworkKey);

        Level(scenario, RiskLevel.Medium);
    }

    [Fact]
    public void Auskunftsprogramm_ueber_cmd_zaehlt_fuer_das_Programm()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        var cmd = scenario.Process(2, System32 + "cmd.exe", Sig.Valid, app, 3);
        scenario.Process(3, System32 + "systeminfo.exe", Sig.Valid, cmd, 4);

        var alert = Level(scenario, RiskLevel.Medium);

        Assert.Equal(Updated, alert.Program);
        Assert.Equal(StatementKind.Inference, Assert.Single(alert.Steps, step => step.Indicator == K.SystemProfiling).Kind);
    }

    [Theory]
    [InlineData(System32 + "dienst.exe")]
    [InlineData(@"C:\Windows\explorer.exe")]
    public void Windows_Programm_ist_nur_Information(string program)
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, program, Sig.Valid);
        scenario.Profile(process, 0);

        var alert = Level(scenario, RiskLevel.Information);

        Assert.Contains("Windows", Reason(alert), StringComparison.Ordinal);
        Assert.DoesNotContain(scenario.Analyzer.TakeBaseline(), entry => entry.Kind >= BaselineKind.KnownProgram);
    }

    [Fact]
    public void Installiertes_Programm_wird_verglichen()
    {
        var key = ProgramPath.Key(Installed);
        var scenario = new Scenario(baseline: [Entry(BaselineKind.KnownProgram, "", 40, key)]);
        Update(scenario, path: @"C:\Program Files\Editor\lib\x.dll");
        scenario.Profile(scenario.Process(1, Installed, Sig.Valid, created: 2), 3);

        Level(scenario, RiskLevel.Medium);
    }

    [Fact]
    public void Signiertes_Programm_im_Benutzerprofil_wird_verglichen()
    {
        var key = ProgramPath.Key(InProfile);
        var scenario = new Scenario(baseline: [Entry(BaselineKind.KnownProgram, "", 40, key)]);
        Update(scenario, path: Scenario.User + @"\AppData\Local\Chat\app-1.0.10\resources\app.asar");
        scenario.Profile(Run(scenario, InProfile), 3);

        Level(scenario, RiskLevel.Medium);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Unbekannte_Programme_werden_nicht_verglichen(bool pending)
    {
        var scenario = Known();
        var app = scenario.Process(1, InProfile, pending ? Sig.Pending : Sig.Unsigned);
        scenario.Read(app, 3, Cookies, FileCategory.Credential);

        scenario.Evaluate(30);

        Assert.DoesNotContain(scenario.Analyzer.TakeBaseline(), entry => entry.Kind >= BaselineKind.KnownProgram);
        Assert.All(scenario.Alerts.Values, alert => Assert.DoesNotContain("Nur zur Information", Reason(alert), StringComparison.Ordinal));
    }

    [Fact]
    public void Merkmale_werden_gemerkt()
    {
        var scenario = new Scenario();
        var app = Run(scenario);
        scenario.Profile(app, 3);
        scenario.Read(app, 3, Cookies, FileCategory.Credential);
        scenario.ReadDocuments(app, 3, 30);
        scenario.Send(app, 10, 5000, host: "a.example.com");

        scenario.Evaluate(30);
        var entries = scenario.Analyzer.TakeBaseline().Where(entry => entry.Kind >= BaselineKind.KnownProgram).ToArray();

        Assert.All(entries, entry => Assert.Equal(Key, entry.Program));
        Assert.Equal(
            4, entries.Count(entry => entry.Kind == BaselineKind.ProgramSystemData));
        Assert.Equal("example.com", Assert.Single(entries, entry => entry.Kind == BaselineKind.ProgramDestination).Target);
        Assert.Single(entries, entry => entry.Kind == BaselineKind.ProgramCredentials);
        Assert.Single(entries, entry => entry.Kind == BaselineKind.ProgramPersonalFiles);
        Assert.Single(entries, entry => entry.Kind == BaselineKind.ProgramFile);
        Assert.Single(entries, entry => entry.Kind == BaselineKind.KnownProgram);
    }

    [Fact]
    public void Ab_20_Zielen_wird_nicht_mehr_verglichen()
    {
        var scenario = Known();
        var app = Run(scenario);
        for (var i = 0; i < 25; i++)
        {
            scenario.Send(app, 3 + (i * 0.1), 5000, ip: $"93.184.216.{i + 1}", host: $"ziel{i}.test{i}.example");
        }

        scenario.Evaluate(30);
        var targets = scenario.Analyzer.TakeBaseline().Where(entry => entry.Kind == BaselineKind.ProgramDestination).ToArray();

        Assert.Equal(ProgramMemory.MaxDestinations, targets.Length);
        Assert.Contains(targets, entry => entry.Target == ProgramMemory.ManyDestinations);

        Update(scenario, 31);
        scenario.Send(app, 40, 5000, host: "ganz.neu.invalid");
        scenario.Evaluate(50);

        Assert.Empty(scenario.Alerts);
    }

    [Fact]
    public void Eine_Flut_neuer_Ziele_nach_Update_schaltet_den_Vergleich_nicht_ab()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        scenario.ReadDocuments(app, 3, 30);
        for (var i = 0; i < 40; i++)
        {
            scenario.Send(app, 4 + (i * 0.1), 5000, ip: $"93.184.216.{i + 1}", host: $"ziel{i}.test{i}.example");
        }

        var alert = Level(scenario, RiskLevel.Medium);

        Assert.Equal([K.ManyPersonalFiles, .. Enumerable.Repeat(K.NewDestination, ProgramLedger.MaxDestinationSteps)], Scenario.Indicators(alert));
    }

    [Fact]
    public void Die_groesste_Uebertragung_verschwindet_nicht_hinter_vielen_kleinen()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        for (var i = 0; i < 40; i++)
        {
            scenario.Send(app, 4 + (i * 0.1), 5000, ip: $"93.184.216.{i + 1}", host: $"ziel{i}.test{i}.example");
        }

        var flood = scenario.Single(10);
        scenario.Send(app, 12, 9_000_000, ip: "93.184.217.1", host: "abfluss.invalid");
        var alert = Assert.Single(scenario.Evaluate(20));

        Assert.Equal(flood.Id, alert.Id);
        Assert.DoesNotContain(flood.Steps, step => step.Target == "abfluss.invalid");
        Assert.Contains(alert.Steps, step => step.Target == "abfluss.invalid");
        Assert.Equal(ProgramLedger.MaxDestinationSteps, alert.Steps.Count(step => step.Indicator == K.NewDestination));
        Assert.Subset(
            alert.Steps.Select(step => step.Target).ToHashSet(),
            flood.Steps.Where(step => step.Target is not null).OrderBy(step => step.TimeUtc).Take(10).Select(step => step.Target).ToHashSet());
        Assert.Contains("an 41 neue Ziele, darunter: abfluss.invalid", Reason(alert), StringComparison.Ordinal);
    }

    [Fact]
    public void Ein_bekanntes_Ziel_bleibt_trotz_vieler_neuer_bekannt()
    {
        var scenario = Known(Entry(BaselineKind.ProgramDestination, "bekannt.example", 40));
        Update(scenario);
        var app = Run(scenario, Updated);
        for (var i = 0; i < 40; i++)
        {
            scenario.Send(app, 4 + (i * 0.1), 5000, ip: $"93.184.216.{i + 1}", host: $"ziel{i}.test{i}.example");
            scenario.Send(app, 4 + (i * 0.1), 50_000, ip: "93.184.217.1", host: "www.bekannt.example");
        }

        var alert = scenario.Single(10);

        Assert.DoesNotContain(alert.Steps, step => step.Target == "www.bekannt.example");
        Assert.Contains("an 40 neue Ziele", Reason(alert), StringComparison.Ordinal);
    }

    [Fact]
    public void Nach_einem_Lesefehler_wird_ohne_neue_Aktivitaet_erneut_bewertet()
    {
        var fail = true;
        var analyzer = new BehaviorAnalyzer(
            Scenario.Settings, History, Scenario.T0, _ => fail ? throw new InvalidOperationException() : null);
        var info = Scenario.Info(1, App, Sig.Valid, created: 2);
        analyzer.Observe(info);
        analyzer.ObserveFile(
            info.Key, Scenario.At(3), Scenario.At(3), Cookies, "", FileCategory.Credential, new FileCounters { Reads = 1 },
            AttributionQuality.Exact);

        Assert.Empty(analyzer.Evaluate(Scenario.At(10)));
        Assert.IsType<InvalidOperationException>(analyzer.TakeFailure());
        fail = false;

        Assert.Single(analyzer.Evaluate(Scenario.At(12)));
        Assert.Empty(analyzer.Evaluate(Scenario.At(14)));
    }

    [Fact]
    public void Sehr_tiefe_Pfade_kosten_wenig()
    {
        var scenario = Known();
        var path = Folder + @"\app-1.0.10" + string.Concat(Enumerable.Repeat(@"\a", 16_000)) + @"\x.dll";
        var before = GC.GetAllocatedBytesForCurrentThread();

        Update(scenario, 1, path);

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1024 * 1024);
        scenario.Read(Run(scenario, Updated), 3, Cookies, FileCategory.Credential);
        Level(scenario, RiskLevel.Medium);
    }

    [Fact]
    public void Flut_neuer_Programme_verdraengt_keines_mit_Vorgeschichte()
    {
        var known = ProgramPath.Key(InProfile);
        var memory = new ProgramMemory([], Scenario.Settings);
        memory.Record(known, BaselineKind.KnownProgram, "", Scenario.T0.AddDays(-40));
        memory.Record(known, BaselineKind.KnownProgram, "", Scenario.T0.AddDays(-2));
        for (var i = 0; i < ProgramMemory.MaxOutsidePrograms + 50; i++)
        {
            memory.Record($@"c:\users\a\flut{i}\x.exe", BaselineKind.KnownProgram, "", Scenario.At(i));
        }

        Assert.NotNull(memory.KnownSince(known));
        Assert.Equal(ProgramMemory.MaxOutsidePrograms, memory.Count);
    }

    [Fact]
    public void Adressen_ohne_Namen_sind_zusammen_ein_Ziel()
    {
        var scenario = Known(Entry(BaselineKind.ProgramDestination, DestinationName.Unnamed, 20));
        Update(scenario);
        scenario.Send(Run(scenario, Updated), 3, 5000, ip: "93.184.216.99");

        scenario.Evaluate(30);

        Assert.Empty(scenario.Alerts);
    }

    [Fact]
    public void Jede_neue_Adresse_ohne_Namen_wird_einzeln_gemeldet()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        scenario.Send(app, 3, 5000, ip: "93.184.216.1");
        var first = scenario.Single(10);

        scenario.Send(app, 12, 9_000_000, ip: "93.184.216.2");
        var second = Assert.Single(scenario.Evaluate(20));

        Assert.Equal(first.Id, second.Id);
        Assert.Equal(
            [("93.184.216.1", 5000L), ("93.184.216.2", 9_000_000L)],
            second.Steps.Where(step => step.Indicator == K.NewDestination).Select(step => (step.Target!, step.Bytes!.Value)));
        Assert.Contains("an 2 neue Ziele", Reason(second), StringComparison.Ordinal);
    }

    [Fact]
    public void Information_gibt_es_je_Programm_einmal_und_stuendlich()
    {
        var scenario = Known();
        var app = Run(scenario);
        scenario.Read(app, 3, Cookies, FileCategory.Credential);
        var first = Assert.Single(scenario.Evaluate(10));

        // Dieselben Fakten erneut zu bewerten ist keine Wiederholung.
        scenario.ReadDocuments(app, 2, 1);
        Assert.Empty(scenario.Evaluate(12));

        scenario.Read(app, 20, Cookies, FileCategory.Credential);
        Assert.Empty(scenario.Evaluate(21));
        scenario.Read(app, 30, Cookies, FileCategory.Credential);
        Assert.Empty(scenario.Evaluate(31));

        var later = Assert.Single(scenario.Evaluate(3700));
        Assert.Equal((first.Id, 3, Scenario.At(30)), (later.Id, later.Occurrences, later.LastUtc));
        Assert.Equal(ProgramComparison.Id(ProgramComparison.InformationPrefix + Key), first.Id);
    }

    [Fact]
    public void Beim_Beenden_wird_Ausstehendes_sofort_gemeldet()
    {
        var scenario = Known();
        var app = Run(scenario);
        scenario.Read(app, 3, Cookies, FileCategory.Credential);
        scenario.Evaluate(10);
        scenario.Read(app, 20, Cookies, FileCategory.Credential);
        scenario.Evaluate(21);

        var alert = Assert.Single(scenario.Analyzer.Evaluate(Scenario.At(22), force: true));

        Assert.Equal(2, alert.Occurrences);
    }

    [Fact]
    public void Anstieg_wird_sofort_geschrieben_und_sinkt_nicht()
    {
        var scenario = Known();
        Update(scenario);
        var app = Run(scenario, Updated);
        scenario.Send(app, 3, 5000, host: "neu.example");
        var low = Assert.Single(scenario.Evaluate(10));

        scenario.Read(app, 12, Cookies, FileCategory.Credential);
        var medium = Assert.Single(scenario.Evaluate(14));

        Assert.Equal((RiskLevel.Low, RiskLevel.Medium), (low.Level, medium.Level));
        Assert.Equal(low.Id, medium.Id);
        Assert.Equal([K.CredentialAccess, K.NewDestination], Scenario.Indicators(medium));

        // 20 Minuten später liegt das Ziel nicht mehr im Fenster.
        scenario.Read(app, 1200, Cookies, FileCategory.Credential);
        scenario.Evaluate(1201);
        var after = Assert.Single(scenario.Analyzer.Evaluate(Scenario.At(1203), force: true));

        Assert.Equal(RiskLevel.Medium, after.Level);
        Assert.Equal([K.CredentialAccess, K.NewDestination], Scenario.Indicators(after));
        Assert.Contains("neu.example", Reason(after), StringComparison.Ordinal);
    }

    [Fact]
    public void Nach_Neustart_wird_auf_der_gespeicherten_Warnung_aufgesetzt()
    {
        var before = Known();
        Update(before);
        var app = Run(before, Updated);
        before.Read(app, 3, Cookies, FileCategory.Credential);
        before.Send(app, 4, 5000, host: "neu.example");
        var stored = before.Single(10) with { Occurrences = 7 };
        var baseline = before.Analyzer.TakeBaseline();
        var reads = 0;

        // Der neue Lauf sieht nur noch viele Dateien.
        var analyzer = new BehaviorAnalyzer(
            Scenario.Settings,
            [.. History, .. baseline],
            Scenario.At(100),
            id =>
            {
                reads++;
                return id == stored.Id ? stored : null;
            });
        var info = Scenario.Info(1, Updated, Sig.Valid, created: 2);
        analyzer.Observe(info);
        for (var i = 0; i < 30; i++)
        {
            analyzer.ObserveFile(
                info.Key, Scenario.At(110), Scenario.At(110), $@"{Scenario.Docs}\n{i}.docx", "", FileCategory.Document,
                new FileCounters { Reads = 1 }, AttributionQuality.Exact);
        }

        var alert = Assert.Single(analyzer.Evaluate(Scenario.At(120)));

        Assert.Equal((stored.Id, RiskLevel.Medium, 8, stored.FirstUtc), (alert.Id, alert.Level, alert.Occurrences, alert.FirstUtc));
        Assert.Equal([K.ManyPersonalFiles, K.CredentialAccess, K.NewDestination], Scenario.Indicators(alert));
        analyzer.ObserveFile(
            info.Key, Scenario.At(130), Scenario.At(130), $@"{Scenario.Docs}\n0.docx", "", FileCategory.Document,
            new FileCounters { Reads = 1 }, AttributionQuality.Exact);
        analyzer.Evaluate(Scenario.At(140));
        Assert.Equal(1, reads);
    }

    [Fact]
    public void Keine_Doppelmeldung_neben_der_Warnung_zum_Vorgang()
    {
        var scenario = new Scenario(reportSigned: true);
        var app = Run(scenario, InProfile);
        scenario.Profile(app, 3);

        var alert = Level(scenario, RiskLevel.Low);

        Assert.DoesNotContain("Vergleich", Reason(alert), StringComparison.Ordinal);
        // Die Merkmale werden trotzdem gemerkt.
        Assert.Contains(scenario.Analyzer.TakeBaseline(), entry => entry.Kind == BaselineKind.ProgramSystemData);
    }

    [Fact]
    public void Flut_ausserhalb_der_Programmordner_verdraengt_keine_installierten_Programme()
    {
        var installed = ProgramPath.Key(Installed);
        var memory = new ProgramMemory([], Scenario.Settings);
        memory.Record(installed, BaselineKind.KnownProgram, "", Scenario.T0.AddDays(-100));
        for (var i = 0; i < ProgramMemory.MaxOutsidePrograms + 50; i++)
        {
            memory.Record($@"c:\users\a\flut{i}\x.exe", BaselineKind.KnownProgram, "", Scenario.At(i));
        }

        Assert.Equal(ProgramMemory.MaxOutsidePrograms + 1, memory.Count);
        Assert.NotNull(memory.KnownSince(installed));
        Assert.Null(memory.KnownSince(@"c:\users\a\flut0\x.exe"));
        Assert.Empty(memory.ProgramsIn(@"c:\users\a\flut0"));
    }

    [Fact]
    public void Gesamtgrenze_verdraengt_erst_Programme_ausserhalb()
    {
        var installed = ProgramPath.Key(Installed);
        var memory = new ProgramMemory([], Scenario.Settings, maxEntries: 20);
        memory.Record(installed, BaselineKind.KnownProgram, "", Scenario.T0.AddDays(-100));
        for (var i = 0; i < 100; i++)
        {
            memory.Record($@"c:\users\a\flut{i}\x.exe", BaselineKind.KnownProgram, "", Scenario.At(i));
        }

        Assert.InRange(memory.Count, 1, 20);
        Assert.NotNull(memory.KnownSince(installed));
    }

    [Fact]
    public void Je_Programm_sind_Hashes_und_Updatetage_begrenzt()
    {
        var memory = new ProgramMemory([], Scenario.Settings);
        for (var i = 0; i < 60; i++)
        {
            memory.RecordFile(Key, $"h{i}", Scenario.T0.AddDays(i));
        }

        Assert.Equal(ProgramMemory.MaxUpdates, memory.Updates(Key).Count());
        Assert.Equal(ProgramMemory.MaxHashes + ProgramMemory.MaxUpdates, memory.Count);
        Assert.Equal(Scenario.T0.AddDays(59), memory.Updates(Key).Max());
    }

    [Fact]
    public void Unerhebliche_Dateien_allozieren_nicht()
    {
        var scenario = Known();
        var app = Run(scenario);
        var counters = new FileCounters { Writes = 1, BytesWritten = 100 };
        void Write() => scenario.Analyzer.ObserveFile(
            app.Key, Scenario.At(3), Scenario.At(3), Folder + @"\app-1.0.9\cache\f_0001", "", FileCategory.Other, counters,
            AttributionQuality.Exact);
        Write();

        var before = GC.GetAllocatedBytesForCurrentThread();
        var watch = Stopwatch.StartNew();
        for (var i = 0; i < 100_000; i++)
        {
            Write();
        }

        watch.Stop();
        // Die Laufzeitumgebung legt beim Nachübersetzen vereinzelt etwas an; je Zugriff wäre es ein Vielfaches.
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1000);
        Console.WriteLine($"ObserveFile unerheblich: {watch.Elapsed.TotalMilliseconds} ms je 100000");
        // Weit über dem Gemessenen, damit Last den Test nicht scheitern lässt.
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(1), $"{watch.Elapsed.TotalMilliseconds} ms");
    }
}
