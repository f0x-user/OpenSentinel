using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using K = OpenSentinel.Core.Alerts.IndicatorKind;

namespace OpenSentinel.UnitTests;

public class IndicatorTests
{
    private const string Tool = Scenario.User + @"\Downloads\tool.exe";
    private const string Word = @"C:\Program Files\Microsoft Office\winword.exe";
    private const string PowerShell = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    private const string Cmd = @"C:\Windows\System32\cmd.exe";

    private static K[] Found(Scenario scenario, double at = 120)
    {
        scenario.Evaluate(at);
        return [.. scenario.Alerts.Values.SelectMany(Scenario.Indicators).Distinct().Order()];
    }

    // Ein Autostart-Eintrag (20) und ein unbekanntes Programm (15) ergeben immer eine Warnung.
    private static (Scenario Scenario, ProcessInfo Process) Unknown()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.Autostart(process, 1);
        return (scenario, process);
    }

    [Theory]
    [InlineData(20, 5, true)]
    [InlineData(19, 5, false)]
    [InlineData(20, 130, false)]
    public void Viele_persoenliche_Dateien(int count, double spread, bool expected)
    {
        var (scenario, process) = Unknown();
        for (var i = 0; i < count; i++)
        {
            scenario.Read(process, 2 + (i * spread / (count - 1)), $@"{Scenario.Docs}\d{i}.pdf", FileCategory.Pdf);
        }

        Assert.Equal(expected, Found(scenario, 200).Contains(K.ManyPersonalFiles));
    }

    [Theory]
    [InlineData(Scenario.User + @"\AppData\Roaming\x")]
    [InlineData(Scenario.User + @"\code\node_modules")]
    [InlineData(@"C:\Program Files\x\docs")]
    [InlineData(@"C:\ProgramData\x")]
    public void Programmdateien_zaehlen_nicht_als_persoenlich(string folder)
    {
        var (scenario, process) = Unknown();
        scenario.ReadDocuments(process, 2, 40, folder);

        Assert.DoesNotContain(K.ManyPersonalFiles, Found(scenario));
    }

    [Theory]
    [InlineData(Scenario.User + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data", Tool, false, true)]
    [InlineData(Scenario.User + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data", Scenario.User + @"\chrome.exe", true, false, "Google LLC")]
    // Nur der Dateiname passt, der Unterzeichner nicht.
    [InlineData(Scenario.User + @"\AppData\Local\Google\Chrome\User Data\Default\Login Data", Scenario.User + @"\chrome.exe", true, true)]
    [InlineData(Scenario.User + @"\AppData\Local\Microsoft\Edge\User Data\Default\Cookies", Scenario.User + @"\msedge.exe", true, false, "Microsoft Corporation")]
    [InlineData(Scenario.User + @"\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cookies", Scenario.User + @"\brave.exe", true, false, "Brave Software, Inc.")]
    [InlineData(Scenario.User + @"\AppData\Roaming\Mozilla\Firefox\Profiles\x\key4.db", Scenario.User + @"\firefox.exe", true, false, "Mozilla Corporation")]
    [InlineData(Scenario.User + @"\AppData\Local\Google\Chrome\User Data\Default\Cookies", Scenario.User + @"\brave.exe", true, true, "Brave Software, Inc.")]
    // Für den Vorgang zählen geschützte Programme nicht, der Vergleich je Programm hält es als Information fest.
    [InlineData(Scenario.User + @"\AppData\Roaming\Mozilla\Firefox\Profiles\x\logins.json", @"C:\Program Files\x\x.exe", true, true)]
    [InlineData(Scenario.User + @"\AppData\Roaming\Microsoft\Credentials\ABC", Scenario.User + @"\x.exe", true, true)]
    [InlineData(Scenario.User + @"\.ssh\id_rsa", Tool, false, true)]
    [InlineData(Scenario.User + @"\.ssh\id_rsa", Scenario.User + @"\x.exe", true, false)]
    [InlineData(Scenario.User + @"\.ssh\id_rsa", Cmd, true, false)]
    public void Zugangsdaten_zaehlen_nur_fuer_Fremde(
        string path, string program, bool valid, bool expected, string signer = "Hersteller")
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, program, valid ? Sig.Valid : Sig.Unsigned, signer: signer);
        scenario.Read(process, 1, path, FileCategory.Credential);

        Assert.Equal(expected, Found(scenario).Contains(K.CredentialAccess));
    }

    [Fact]
    public void Schluesseldatei_zaehlt_bei_auffaellig_gestartetem_Interpreter()
    {
        var scenario = new Scenario();
        var word = scenario.Process(1, Word, Sig.Valid);
        var cmd = scenario.Process(2, Cmd, Sig.Valid, word, 1);
        scenario.Read(cmd, 2, Scenario.User + @"\.ssh\id_rsa", FileCategory.Credential);

        Assert.Equal([K.CredentialAccess, K.InterpreterFromDocumentApp], Found(scenario));
    }

    [Theory]
    [InlineData(5, true)]
    [InlineData(4, false)]
    public void Archiv_nach_dem_Lesen(int files, bool expected)
    {
        var (scenario, process) = Unknown();
        scenario.ReadDocuments(process, 2, files);
        scenario.Write(process, 5);

        Assert.Equal(expected, Found(scenario).Contains(K.ArchiveAfterRead));
    }

    [Fact]
    public void Umbenennung_zum_Archiv_zaehlt_aber_Schreiben_vor_dem_Lesen_nicht()
    {
        var (renamed, first) = Unknown();
        renamed.ReadDocuments(first, 2, 5);
        renamed.File(first, 5, Scenario.User + @"\x.tmp", FileCategory.Other, new FileCounters { Renames = 1 }, Scenario.Zip);
        var (early, second) = Unknown();
        early.Write(second, 2);
        early.ReadDocuments(second, 5, 5);

        Assert.Contains(K.ArchiveAfterRead, Found(renamed));
        Assert.DoesNotContain(K.ArchiveAfterRead, Found(early));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Archivuebergabe_braucht_einen_anderen_Prozess(bool other)
    {
        var (scenario, process) = Unknown();
        var child = scenario.Process(2, Scenario.User + @"\send.exe", parent: process, created: 1);
        scenario.ReadDocuments(process, 2, 5);
        scenario.Write(process, 5);
        scenario.Read(other ? child : process, 6, Scenario.Zip, FileCategory.Archive);

        Assert.Equal(other, Found(scenario).Contains(K.ArchiveHandover));
    }

    [Theory]
    [InlineData(1024 * 1024, 100_000_000, true)]
    [InlineData((1024 * 1024) - 1, 100_000_000, false)]
    [InlineData(5000, 20_000, true)] // 25 % der Vergleichsgröße
    [InlineData(4999, 20_000, false)]
    [InlineData(2047, 100, false)]
    public void Senden_nach_dem_Lesen(long sent, long readBytes, bool expected)
    {
        var (scenario, process) = Unknown();
        scenario.ReadDocuments(process, 2, 20, bytes: readBytes / 20);
        scenario.Send(process, 10, sent, host: "example.com");

        Assert.Equal(expected, Found(scenario).Contains(K.UploadAfterRead));
    }

    [Fact]
    public void Senden_ohne_gelesene_Daten_ist_kein_Abfluss()
    {
        var (scenario, process) = Unknown();
        scenario.ReadDocuments(process, 2, 4);
        scenario.Send(process, 10, 5_000_000, host: "example.com");

        Assert.DoesNotContain(K.UploadAfterRead, Found(scenario));
    }

    [Fact]
    public void Zuwachs_wird_aus_absoluten_Summen_gebildet()
    {
        var (scenario, process) = Unknown();
        // Vor dem Lesen 3 MB, danach nur 100 Byte mehr auf derselben Verbindung.
        scenario.Analyzer.Observe(scenario.Connection(process, 3, 3_000_000, host: "a.de", port: 1, first: 2));
        scenario.ReadDocuments(process, 4, 20);
        scenario.Analyzer.Observe(scenario.Connection(process, 20, 3_000_100, host: "a.de", port: 1, first: 2));
        scenario.Analyzer.Observe(scenario.Connection(process, 30, 3_000_100, host: "a.de", port: 1, first: 2));

        Assert.DoesNotContain(K.UploadAfterRead, Found(scenario));
    }

    [Fact]
    public void Ueberlappender_Zeitraum_ist_eine_Ableitung_mit_geringerer_Sicherheit()
    {
        var (scenario, process) = Unknown();
        scenario.ReadDocuments(process, 5, 20);
        scenario.Analyzer.Observe(scenario.Connection(process, 10, 2_000_000, host: "a.de", first: 1));

        var alert = scenario.Single();

        var step = Assert.Single(alert.Steps, step => step.Indicator == K.UploadAfterRead);
        Assert.Equal(StatementKind.Inference, step.Kind);
        Assert.Equal(Confidence.Medium, alert.Confidence);
        Assert.Contains("Reihenfolge nicht eindeutig.", alert.Caveats.De());
        Assert.Contains("Der Inhalt der Übertragung ist nicht bekannt.", alert.Caveats.De());
    }

    [Theory]
    [InlineData(10 * 1024 * 1024, 1000, true)]
    [InlineData((10 * 1024 * 1024) - 1, 0, false)]
    [InlineData(10 * 1024 * 1024, 5 * 1024 * 1024, false)]
    public void Grosser_Upload(long sent, long received, bool expected)
    {
        var (scenario, process) = Unknown();
        scenario.Send(process, 10, sent, host: "a.de", received: received);

        Assert.Equal(expected, Found(scenario).Contains(K.LargeUpload));
    }

    [Theory]
    [InlineData(25, null, true)]
    [InlineData(1, null, false)] // Lernzeit
    [InlineData(25, "a.de", false)] // Ziel bekannt
    public void Neues_Ziel(int hoursSinceStart, string? knownHost, bool expected)
    {
        List<BaselineEntry> baseline = [new(BaselineKind.Start, "", "", Scenario.T0.AddHours(-hoursSinceStart), Scenario.T0)];
        if (knownHost is not null)
        {
            baseline.Add(new(BaselineKind.Destination, Tool, knownHost, Scenario.T0.AddDays(-2), Scenario.T0.AddDays(-2)));
        }

        var scenario = new Scenario(baseline: baseline);
        var process = scenario.Process(1, Tool);
        scenario.Autostart(process, 1);
        scenario.Send(process, 10, 100, host: "A.de");

        Assert.Equal(expected, Found(scenario).Contains(K.NewDestination));
    }

    [Theory]
    [InlineData(25, false, K.NewProgram)]
    [InlineData(25, true, K.ChangedProgram)]
    [InlineData(1, false, null)]
    public void Neue_und_geaenderte_Programme(int hoursSinceStart, bool pathKnown, K? expected)
    {
        List<BaselineEntry> baseline = [new(BaselineKind.Start, "", "", Scenario.T0.AddHours(-hoursSinceStart), Scenario.T0)];
        if (pathKnown)
        {
            baseline.Add(new(BaselineKind.Program, Tool, "alt", Scenario.T0.AddDays(-3), Scenario.T0.AddDays(-3)));
        }

        var scenario = new Scenario(baseline: baseline);
        scenario.Autostart(scenario.Process(1, Tool), 1);

        Assert.Equal(expected, Found(scenario).Cast<K?>().FirstOrDefault(k => k is K.NewProgram or K.ChangedProgram));
    }

    [Fact]
    public void Lange_bekanntes_Programm_ist_nicht_neu()
    {
        var scenario = new Scenario(baseline:
        [
            new(BaselineKind.Start, "", "", Scenario.T0.AddDays(-9), Scenario.T0),
            new(BaselineKind.Program, Tool, "H-" + Tool, Scenario.T0.AddDays(-2), Scenario.T0),
        ]);
        scenario.Autostart(scenario.Process(1, Tool), 1);

        Assert.DoesNotContain(K.NewProgram, Found(scenario));
    }

    [Theory]
    [InlineData(Tool, null, 0, ConnectionDirection.Outbound, true)]
    [InlineData(Tool, "a.de", 0, ConnectionDirection.Outbound, false)]
    [InlineData(Tool, null, 0, ConnectionDirection.Unknown, false)]
    [InlineData(Tool, null, -3600, ConnectionDirection.Outbound, false)] // lief schon vor dem Start
    [InlineData(Scenario.User + @"\firefox.exe", null, 0, ConnectionDirection.Outbound, true)] // unsigniert ist kein Browser
    public void Verbindung_ohne_Domain(string path, string? host, int created, ConnectionDirection direction, bool expected)
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, path, created: created);
        scenario.Autostart(process, 1);
        scenario.Analyzer.Observe(scenario.Connection(process, 10, 0, host: host, direction: direction));

        Assert.Equal(expected, Found(scenario).Contains(K.NoDomain));
    }

    [Theory]
    [InlineData(20, 10, true)]
    [InlineData(19, 10, false)]
    [InlineData(20, 320, false)]
    public void Viele_Adressen_ohne_Domain(int count, int spread, bool expected)
    {
        var (scenario, process) = Unknown();
        for (var i = 0; i < count; i++)
        {
            scenario.Send(process, 10 + (i * spread / (double)(count - 1)), 0, $"93.184.0.{i + 1}");
        }

        Assert.Equal(expected, Found(scenario, 400).Contains(K.ManyDestinations));
    }

    [Theory]
    [InlineData("93.184.216.34", true)]
    [InlineData("192.168.1.1", false)]
    public void Dokument_startet_Interpreter_mit_Internetverbindung(string ip, bool contact)
    {
        var scenario = new Scenario();
        var word = scenario.Process(1, Word, Sig.Valid);
        var cmd = scenario.Process(2, Cmd, Sig.Valid, word, 1);
        var curl = scenario.Process(3, @"C:\Windows\System32\curl.exe", Sig.Valid, cmd, 2);
        scenario.Send(curl, 3, 100, ip, "a.de");

        var alert = scenario.Single();

        Assert.Contains(K.InterpreterFromDocumentApp, Scenario.Indicators(alert));
        Assert.Equal(contact, Scenario.Indicators(alert).Contains(K.ExternalContactAfterInterpreter));
        Assert.Equal(contact ? RiskLevel.Medium : RiskLevel.Low, alert.Level);
    }

    [Fact]
    public void Interpreter_aus_normalem_Elternprozess_ist_unauffaellig()
    {
        var scenario = new Scenario();
        var explorer = scenario.Process(1, @"C:\Windows\explorer.exe", Sig.Valid);
        var cmd = scenario.Process(2, Cmd, Sig.Valid, explorer, 1);
        scenario.Autostart(cmd, 2);
        scenario.Send(cmd, 3, 100, host: "a.de");

        Assert.Empty(Found(scenario));
    }

    [Fact]
    public void Interpreter_von_unbekanntem_Programm()
    {
        var (scenario, process) = Unknown();
        scenario.Process(2, Cmd, Sig.Valid, process, 2);

        Assert.Contains(K.InterpreterFromUnfamiliar, Found(scenario));
    }

    [Theory]
    [InlineData("powershell -e SQBFAFgA", true)]
    [InlineData("powershell -NoP -enc SQBFAFgA", true)]
    [InlineData("powershell /EncodedCommand SQBFAFgA", true)]
    [InlineData("powershell -ec SQBFAFgA", true)]
    [InlineData("powershell \u2013enc SQBFAFgA", true)]
    [InlineData("powershell \u2014enc SQBFAFgA", true)]
    [InlineData("powershell \u2015enc SQBFAFgA", true)]
    [InlineData("powershell -w 1 -c DownloadString", true)]
    [InlineData("powershell -w hid -c DownloadString", true)]
    [InlineData("powershell -WindowStyle:Hidden -c DownloadString", true)]
    [InlineData("powershell -w normal -c DownloadString", false)]
    [InlineData("powershell -e\"nc\" SQBFAFgA", true)]
    [InlineData("powershell \"-enc\" SQBFAFgA", true)]
    [InlineData("powershell \"\"\" -enc SQBFAFgA", true)]
    [InlineData("\"C:\\a -c b\\powershell.exe\" -enc SQBFAFgA", true)]
    [InlineData("\"C:\\a -enc b\\powershell.exe\" -File x.ps1", false)]
    [InlineData("powershell -w hidden -c DownloadString", true)]
    [InlineData("powershell -ExecutionPolicy Bypass -File x.ps1", false)]
    [InlineData("powershell -w hidden -c Get-Date", false)]
    [InlineData("powershell -c \"cmd -e x\"", false)]
    public void Verschleierter_Befehl(string commandLine, bool expected)
    {
        var (scenario, process) = Unknown();
        scenario.Process(2, PowerShell, Sig.Valid, process, 2, commandLine);

        Assert.Equal(expected, Found(scenario).Contains(K.HiddenCommand));
        Assert.DoesNotContain(scenario.Alerts.Values.SelectMany(a => a.Steps), s => s.Text.ToStorage().Contains("SQBFAFgA", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("a", new string[0])]
    [InlineData("a  b\tc ", new[] { "b", "c" })]
    [InlineData("\"a b\" \"c d\"", new[] { "c d" })]
    [InlineData("a \"\"", new[] { "" })]
    [InlineData("a b\\\\\"c d\"", new[] { "b\\c d" })]
    [InlineData("a \\\"b", new[] { "\"b" })]
    [InlineData("a c:\\x\\", new[] { "c:\\x\\" })]
    [InlineData("a \"b", new[] { "b" })]
    public void Zerlegung_wie_das_Zielprogramm(string commandLine, string[] expected)
    {
        Assert.Equal(expected, CommandPatterns.Arguments(commandLine, staysQuoted: false));
        Assert.Equal(expected, CommandPatterns.Arguments(commandLine, staysQuoted: true));
    }

    [Fact]
    public void Doppelte_Anfuehrungszeichen_werden_in_beiden_Lesarten_zerlegt()
    {
        Assert.Equal(["b\" c", "d"], CommandPatterns.Arguments("a \"b\"\" c\" d", staysQuoted: true));
        Assert.Equal(["b\"", "c d"], CommandPatterns.Arguments("a \"b\"\" c\" d", staysQuoted: false));
    }

    [Fact]
    public void Verschleierter_Befehl_zaehlt_nur_zusammen_mit_einem_anderen_Verhalten()
    {
        var alone = new Scenario();
        alone.Process(1, PowerShell, Sig.Valid, commandLine: "powershell -enc AAAA");
        var scenario = new Scenario();
        var certutil = scenario.Process(1, @"C:\Windows\System32\certutil.exe", Sig.Valid, commandLine: "certutil -urlcache");
        scenario.Autostart(certutil, 1);
        scenario.Registry(certutil, 2, @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "C:", RegistryCategory.Defender);

        Assert.Empty(Found(alone));
        Assert.Contains(K.HiddenCommand, Found(scenario));
    }

    [Theory]
    [InlineData(Scenario.User + @"\svchost.exe", true)]
    [InlineData(@"C:\Windows\System32\svchost.exe", false)]
    public void Systemname_am_falschen_Ort(string path, bool expected)
    {
        var scenario = new Scenario();
        scenario.Autostart(scenario.Process(1, path), 1);

        Assert.Equal(expected, Found(scenario).Contains(K.SystemNameElsewhere));
    }

    [Theory]
    [InlineData(Tool, Scenario.User + @"\anderswo\version.dll", true)]
    [InlineData(Tool, Scenario.User + @"\anderswo\eigene.dll", false)]
    [InlineData(Tool, Scenario.User + @"\anderswo\vcruntime140.dll", false)]
    [InlineData(Tool, @"C:\Windows\System32\version.dll", false)]
    [InlineData(Tool, @"C:\Windows\System32\spool\PRINTERS\version.dll", true)]
    [InlineData(@"C:\Windows\System32\rundll32.exe", Scenario.User + @"\anderswo\eigene.dll", true)]
    [InlineData(@"C:\Windows\System32\rundll32.exe", Scenario.User + @"\anderswo\daten.dat", true)]
    [InlineData(Scenario.User + @"\rundll32.exe", Scenario.User + @"\rundll32.exe", false)]
    public void Ungewoehnliches_Modul(string program, string module, bool expected)
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, program, program == Tool ? Sig.Unsigned : Sig.Valid);
        scenario.Module(process, 2, module);
        scenario.Autostart(process, 3);
        scenario.DisableDefender(process, 4);

        Assert.Equal(expected, Found(scenario).Contains(K.UnusualModule));
    }

    [Fact]
    public void Modul_aus_dem_eigenen_Ordner_braucht_ein_weiteres_Merkmal()
    {
        var alone = new Scenario();
        alone.Module(alone.Process(1, Tool), 1, Scenario.User + @"\Downloads\version.dll");
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.Module(process, 1, Scenario.User + @"\Downloads\version.dll");
        scenario.Autostart(process, 2);

        Assert.Empty(Found(alone));
        Assert.Contains(K.UnusualModule, Found(scenario));
    }

    [Theory]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\x", "ImagePath", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\x\Parameters", "ServiceDll", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\bam\State\UserSettings\S-1-5-21", @"\Device\x.exe", RegistryCategory.Service, false)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters", "", RegistryCategory.Service, false)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\x\Performance", "Library", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\WinSock2\Parameters", "AutodialDLL", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\x", "Id", RegistryCategory.ScheduledTask, true)]
    [InlineData(@"HKU\x\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "x", RegistryCategory.Autostart, false)]
    [InlineData(@"HKU\x\Software\x", "x", RegistryCategory.Other, false)]
    public void Autostart_in_der_Registry(string path, string value, RegistryCategory category, bool expected)
    {
        var scenario = new Scenario();
        scenario.Registry(scenario.Process(1, Tool), 1, path, value, category);

        Assert.Equal(expected, Found(scenario).Contains(K.AutostartChange));
    }

    [Fact]
    public void Geoeffneter_Schluessel_ohne_Wert_ist_kein_Autostart()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.Analyzer.ObserveRegistry(
            process.Key, Scenario.At(1), @"HKU\x\Software\Microsoft\Windows\CurrentVersion\Run", "", RegistryCategory.Autostart,
            new RegistryCounters { Creates = 1 }, AttributionQuality.Exact);

        Assert.DoesNotContain(K.AutostartChange, Found(scenario));
    }

    [Fact]
    public void Datei_im_Startordner_ist_Autostart()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.Write(process, 1, Scenario.User + @"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk", FileCategory.Other);

        Assert.Contains(K.AutostartChange, Found(scenario));
    }

    [Theory]
    [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", RegistryCategory.Defender, true)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", @"C:\x", RegistryCategory.Defender, true)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend", "Start", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\mpssvc", "Start", RegistryCategory.Service, true)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender", "ProductStatus", RegistryCategory.Defender, false)]
    [InlineData(@"HKLM\SOFTWARE\x", "EnableLUA", RegistryCategory.Other, false)]
    public void Sicherheitseinstellung(string path, string value, RegistryCategory category, bool expected)
    {
        var scenario = new Scenario();
        scenario.Registry(scenario.Process(1, Tool), 1, path, value, category);

        var found = Found(scenario);

        Assert.Equal(expected, found.Contains(K.SecurityChange));
        if (expected)
        {
            Assert.DoesNotContain(K.AutostartChange, found);
            Assert.Contains("Der gesetzte Wert ist nicht bekannt.", scenario.Alerts.Values.Single().Caveats.De());
        }
    }

    [Fact]
    public void Aenderungen_nur_vertrauter_Programme_zaehlen_nicht()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Scenario.User + @"\app.exe", Sig.Valid);
        scenario.Autostart(process, 1);
        scenario.DisableDefender(process, 2);

        Assert.Empty(Found(scenario));
    }
}
