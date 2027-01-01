using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.UnitTests;

public class SystemDataRulesTests
{
    private const string App = Scenario.User + @"\AppData\Local\app\werkzeug.exe";
    private const string Report = Scenario.User + @"\AppData\Local\Temp\bericht.txt";
    private const string System32 = @"C:\Windows\System32\";

    private static void Store(Scenario scenario, ProcessInfo process, double at, string path = Report) =>
        scenario.Write(process, at, path, FileCategory.Other, 500);

    private static IndicatorKind[] Found(Scenario scenario, double at = 700)
    {
        scenario.Evaluate(at);
        return scenario.Alerts.Count == 0 ? [] : Scenario.Indicators(Assert.Single(scenario.Alerts.Values));
    }

    [Fact]
    public void Drei_Arten_melden_nicht_vier_melden_niedrig()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.RegistryRead(app, 0, Scenario.CpuKey);
        scenario.RegistryRead(app, 1, Scenario.TpmKey);
        scenario.RegistryRead(app, 2, Scenario.UsersKey);
        scenario.Evaluate(10);
        Assert.Empty(scenario.Alerts);

        scenario.RegistryRead(app, 20, Scenario.NetworkKey);

        var alert = scenario.Single(30);
        Assert.Equal(RiskLevel.Low, alert.Level);
        Assert.Equal("Computerdaten ausgelesen", alert.Title.De());
        var step = Assert.Single(alert.Steps, step => step.Indicator == IndicatorKind.SystemProfiling);
        Assert.Equal("Computerdaten ausgelesen: Prozessor, TPM, Benutzerkonten, Netzwerk.", step.Text.De());
        Assert.Equal(StatementKind.Observation, step.Kind);
        Assert.Equal(4, step.FileCount);
        Assert.Contains(Scenario.CpuKey, step.Files);
        var text = AlertText.Format(alert, OpenSentinel.Core.Text.Texts.German);
        Assert.Contains("Fundstellen: ", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Dateien", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Ueber_mehr_als_zwei_Minuten_verteilt_meldet_nicht()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.RegistryRead(app, 0, Scenario.CpuKey);
        scenario.RegistryRead(app, 45, Scenario.TpmKey);
        scenario.RegistryRead(app, 90, Scenario.UsersKey);
        scenario.RegistryRead(app, 150, Scenario.NetworkKey);
        Store(scenario, app, 151);

        Assert.Empty(Found(scenario));
    }

    [Fact]
    public void Blosses_Oeffnen_zaehlt_nicht()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        foreach (var key in new[] { Scenario.CpuKey, Scenario.TpmKey, Scenario.UsersKey, Scenario.NetworkKey })
        {
            scenario.Analyzer.ObserveRegistry(
                app.Key, Scenario.At(1), key, "", RegistryCategory.Other, new RegistryCounters { Opens = 1 },
                AttributionQuality.Exact);
        }

        Assert.Empty(Found(scenario));
    }

    [Fact]
    public void Datei_danach_ergibt_mittel()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.Profile(app, 0);
        scenario.Evaluate(10);
        Store(scenario, app, 20);

        var alert = scenario.Single(30);

        Assert.Equal(RiskLevel.Medium, alert.Level);
        Assert.Equal(50, alert.Score);
        var step = Assert.Single(alert.Steps, step => step.Indicator == IndicatorKind.SystemDataStored);
        Assert.Equal(StatementKind.Inference, step.Kind);
        Assert.Contains("Den Inhalt sieht OpenSentinel nicht.", step.Text.De(), StringComparison.Ordinal);
        Assert.Equal([Report], step.Files);
        Assert.Equal(500, step.Bytes);
        Assert.Contains("Der Inhalt der geschriebenen Dateien ist nicht bekannt.", alert.Caveats.De());
        Assert.Contains("Dateien: " + Report, AlertText.Format(alert, OpenSentinel.Core.Text.Texts.German), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(302, true)]
    [InlineData(304, false)]
    public void Nur_innerhalb_von_fuenf_Minuten_nach_der_Schwelle(double written, bool stored)
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        // Die Schwelle ist bei 3 s erreicht.
        scenario.Profile(app, 0);
        Store(scenario, app, written);

        Assert.Equal(stored, Found(scenario).Contains(IndicatorKind.SystemDataStored));
    }

    [Fact]
    public void Die_letzte_Schreibzeit_zaehlt()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        Store(scenario, app, 1);
        scenario.Profile(app, 100);
        Store(scenario, app, 110);

        Assert.Contains(IndicatorKind.SystemDataStored, Found(scenario));
    }

    [Fact]
    public void Ankunftsreihenfolge_spielt_keine_Rolle()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        Store(scenario, app, 20);
        scenario.Evaluate(25);
        Assert.Empty(scenario.Alerts);

        scenario.Profile(app, 0);

        Assert.Equal(RiskLevel.Medium, scenario.Single(30).Level);
    }

    [Theory]
    [InlineData(Scenario.User + @"\AppData\Local\app\daten.sqlite", true)]
    [InlineData(Scenario.User + @"\AppData\Local\app\daten.zip", true)]
    [InlineData(@"C:\Windows\Temp\daten.json", true)]
    [InlineData(Scenario.User + @"\AppData\Local\app\daten.dll", false)]
    [InlineData(@"C:\Program Files\app\daten.txt", false)]
    public void Nur_Datendateien_ausserhalb_geschuetzter_Orte(string path, bool stored)
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.Profile(app, 0);
        Store(scenario, app, 20, path);

        Assert.Equal(stored, Found(scenario).Contains(IndicatorKind.SystemDataStored));
    }

    [Fact]
    public void Umbenennen_in_eine_Datendatei_zaehlt()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.Profile(app, 0);
        scenario.File(app, 20, Scenario.User + @"\x.part", FileCategory.Other, new FileCounters { Renames = 1 }, Report);

        Assert.Contains(IndicatorKind.SystemDataStored, Found(scenario));
    }

    [Fact]
    public void Signiertes_Programm_hoechstens_Information()
    {
        var scenario = new Scenario(baseline: Scenario.Familiar(App));
        var app = scenario.Process(1, App, Sig.Valid);
        scenario.Profile(app, 0);
        Store(scenario, app, 20);
        scenario.Evaluate(30);

        Assert.All(scenario.Alerts.Values, alert => Assert.Equal(RiskLevel.Information, alert.Level));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Signiertes_Programm_meldet_nur_mit_der_Option_niedrig(bool reportSigned)
    {
        var scenario = new Scenario(reportSigned: reportSigned, baseline: Scenario.Familiar(App));
        var app = scenario.Process(1, App, Sig.Valid);
        scenario.Profile(app, 0);
        scenario.Evaluate(30);

        var alert = Assert.Single(scenario.Alerts.Values);
        // Ohne die Option hält nur der Vergleich je Programm das bekannte Verhalten als Information fest.
        Assert.Equal(reportSigned ? RiskLevel.Low : RiskLevel.Information, alert.Level);
        Assert.Equal("Computerdaten ausgelesen", alert.Title.De());
    }

    [Fact]
    public void Mit_der_Option_bleibt_signiert_mit_Datei_niedrig()
    {
        var scenario = new Scenario(reportSigned: true);
        var app = scenario.Process(1, App, Sig.Valid);
        scenario.Profile(app, 0);
        Store(scenario, app, 20);

        Assert.Equal(RiskLevel.Low, scenario.Single(30).Level);
    }

    // Erst offen und deshalb gemeldet; die bestandene Prüfung nimmt die Meldung mit der Option nicht zurück.
    [Theory]
    [InlineData(false, RiskLevel.Information)]
    [InlineData(true, RiskLevel.Low)]
    public void Nach_der_Pruefung_bleibt_die_Warnung_nur_mit_der_Option(bool reportSigned, RiskLevel expected)
    {
        var scenario = new Scenario(reportSigned: reportSigned, baseline: Scenario.Familiar(App));
        var app = scenario.Process(1, App, Sig.Pending);
        scenario.Profile(app, 0);
        Store(scenario, app, 5);
        Assert.Equal(RiskLevel.Low, scenario.Single(10).Level);

        scenario.Process(1, App, Sig.Valid);
        scenario.Evaluate(20);

        Assert.Equal(expected, Assert.Single(scenario.Alerts.Values).Level);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Nur_geschuetzte_Programme_bleiben_auch_mit_der_Option_ohne_Warnung(bool reportSigned)
    {
        const string Installed = @"C:\Program Files\app\werkzeug.exe";
        var scenario = new Scenario(reportSigned: reportSigned, baseline: Scenario.Familiar(Installed));
        var app = scenario.Process(1, Installed, Sig.Valid);
        scenario.Profile(app, 0);
        Store(scenario, app, 20);
        scenario.Evaluate(30);

        // Nur der Vergleich je Programm hält es fest.
        Assert.Equal(RiskLevel.Information, Assert.Single(scenario.Alerts.Values).Level);
    }

    [Fact]
    public void Geschuetzte_Programme_zaehlen_nicht()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        var service = scenario.Process(2, System32 + "dienst.exe", Sig.Valid, app, 1);
        scenario.Profile(service, 2);
        Store(scenario, app, 20);
        scenario.Evaluate(30);

        // Für den Vorgang zählt es nicht; das Windows-Programm selbst wird nur als Information festgehalten.
        Assert.All(scenario.Alerts.Values, alert => Assert.Equal(RiskLevel.Information, alert.Level));
        Assert.DoesNotContain(scenario.Alerts.Values, alert => alert.Program == App);
    }

    [Fact]
    public void Auskunftsprogramm_ohne_Vorgang_zaehlt_nicht()
    {
        var scenario = new Scenario();
        var explorer = scenario.Process(1, @"C:\Windows\explorer.exe", Sig.Valid);
        scenario.Process(2, System32 + "systeminfo.exe", Sig.Valid, explorer, 1);

        Assert.Empty(Found(scenario));
    }

    [Fact]
    public void Unbekanntes_Programm_mit_Auskunftsprogrammen_als_Kindern()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.Process(2, System32 + "systeminfo.exe", Sig.Valid, app, 1);
        scenario.Process(3, System32 + "ipconfig.exe", Sig.Valid, app, 2);
        scenario.Process(4, System32 + "whoami.exe", Sig.Valid, app, 3);

        var alert = scenario.Single(10);

        Assert.Equal(RiskLevel.Low, alert.Level);
        Assert.Equal(1, alert.Process.ProcessId);
        var step = Assert.Single(alert.Steps, step => step.Indicator == IndicatorKind.SystemProfiling);
        Assert.Equal(StatementKind.Inference, step.Kind);
        Assert.Equal(["Programm: ipconfig", "Programm: systeminfo", "Programm: whoami"], step.Files);
        Assert.Contains("Benutzerkonten", step.Text.De(), StringComparison.Ordinal);
    }

    [Fact]
    public void Kindprozess_schreibt_nachdem_ein_Geschwister_ausgelesen_hat()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        var helper = scenario.Process(2, Scenario.User + @"\AppData\Local\app\helfer.exe", parent: app, created: 1);
        scenario.Process(3, System32 + "systeminfo.exe", Sig.Valid, app, 2);
        scenario.Evaluate(10);

        Store(scenario, helper, 20);

        Assert.Contains(IndicatorKind.SystemDataStored, Found(scenario, 30));
    }

    [Fact]
    public void Elternprozess_darf_erst_spaeter_gemeldet_werden()
    {
        var scenario = new Scenario();
        var app = Scenario.Info(1, App);
        var writer = Scenario.Info(2, Scenario.User + @"\AppData\Local\app\helfer.exe", parent: app, created: 1);
        var reader = Scenario.Info(3, System32 + "systeminfo.exe", Sig.Valid, app, 2);
        scenario.Analyzer.Observe(reader);
        scenario.Analyzer.Observe(writer);
        scenario.Analyzer.Observe(app);
        scenario.Evaluate(10);

        Store(scenario, writer, 20);

        Assert.Contains(IndicatorKind.SystemDataStored, Found(scenario, 30));
    }

    [Fact]
    public void Auch_nach_dem_Aufraeumen_wird_neu_bewertet()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        scenario.Profile(app, 0);
        scenario.Evaluate(10);
        scenario.Evaluate(100);

        Store(scenario, app, 110);

        Assert.Contains(IndicatorKind.SystemDataStored, Found(scenario, 120));
    }

    [Fact]
    public void WMI_Abfragen_zaehlen_mit_fester_Fundstelle()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        foreach (var name in new[] { "Win32_Processor", "Win32_PhysicalMemory", "Win32_Tpm", "Win32_UserAccount", "Unbekannt" })
        {
            scenario.Wmi(app, 1, name);
        }

        var step = Assert.Single(scenario.Single(10).Steps, step => step.Indicator == IndicatorKind.SystemProfiling);

        Assert.Equal(
            ["WMI: Win32_PhysicalMemory", "WMI: Win32_Processor", "WMI: Win32_Tpm", "WMI: Win32_UserAccount"], step.Files);
    }

    [Fact]
    public void Beispiele_enthalten_jede_Art()
    {
        var scenario = new Scenario();
        var app = scenario.Process(1, App);
        for (var i = 0; i < 40; i++)
        {
            scenario.RegistryRead(app, 1, $@"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\{i}");
        }

        foreach (var name in new[] { "Win32_Tpm", "Win32_UserAccount", "Win32_NetworkAdapter" })
        {
            scenario.Wmi(app, 2, name);
        }

        var step = Assert.Single(scenario.Single(10).Steps, step => step.Indicator == IndicatorKind.SystemProfiling);

        Assert.Equal(20, step.Files.Count);
        Assert.Contains("WMI: Win32_NetworkAdapter", step.Files);
        Assert.Equal(23, step.FileCount);
    }

    [Fact]
    public void Sammlungen_sind_begrenzt_und_verdraengen_das_Aelteste()
    {
        var behavior = new ProcessBehavior(new ProcessKey(1, Scenario.T0));
        for (var i = 0; i <= ProcessBehavior.MaxSystemDataPerKind; i++)
        {
            behavior.AddSystemData($"n{i}", Fact(SystemDataKind.Network, i));
        }

        behavior.AddSystemData("cpu", Fact(SystemDataKind.Processor, 0));
        behavior.AddSystemData("alt", Fact(SystemDataKind.Network, -1));
        for (var i = 0; i <= ProcessBehavior.MaxDataFiles; i++)
        {
            Write($"f{i}", i);
        }

        Write("alt", -1);

        Assert.Equal(ProcessBehavior.MaxSystemDataPerKind + 1, behavior.SystemData.Count);
        Assert.False(behavior.SystemData.ContainsKey("n0"));
        Assert.False(behavior.SystemData.ContainsKey("alt"));
        Assert.True(behavior.SystemData.ContainsKey("cpu"));
        Assert.Equal(ProcessBehavior.MaxDataFiles, behavior.DataFiles.Count);
        Assert.False(behavior.DataFiles.ContainsKey("f0"));
        Assert.False(behavior.DataFiles.ContainsKey("alt"));

        behavior.Prune(Scenario.At(10));

        Assert.False(behavior.SystemData.ContainsKey("cpu"));
        Assert.All(behavior.DataFiles.Values, write => Assert.True(write.LastUtc >= Scenario.At(10)));

        static SystemDataFact Fact(SystemDataKind kind, int at) =>
            new(kind, Scenario.At(at), Scenario.At(at), AttributionQuality.Exact);

        void Write(string path, int at) =>
            behavior.AddDataFile(path, Scenario.At(at), Scenario.At(at), 1, AttributionQuality.Exact);
    }
}
