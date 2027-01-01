using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using K = OpenSentinel.Core.Alerts.IndicatorKind;

namespace OpenSentinel.UnitTests;

[Collection(AllocationTests.Name)]
public class BehaviorAnalyzerTests
{
    private const string Stealer = Scenario.User + @"\Downloads\tool.exe";
    private const string Sender = Scenario.User + @"\Downloads\send.exe";

    private static readonly K[] FullChain =
        [K.UnfamiliarProgram, K.ManyPersonalFiles, K.ArchiveAfterRead, K.ArchiveHandover, K.UploadAfterRead, K.NoDomain];

    // Die Eingaben der vollen Kette als einzeln vertauschbare Schritte.
    private static List<Action<Scenario>> Chain(Sig sig = Sig.Unsigned, double sendAt = 40, int basePid = 1, double offset = 0)
    {
        // Jeder Lauf hat sein eigenes Archiv, sonst gälten die Läufe als ein Vorgang.
        var zip = basePid == 1 ? Scenario.Zip : Scenario.User + $@"\AppData\Local\Temp\x{basePid}.zip";
        var parent = Scenario.Info(basePid, Stealer, sig, created: offset);
        var child = Scenario.Info(basePid + 1, Sender, sig, parent, offset + 25);
        List<Action<Scenario>> actions = [s => s.Analyzer.Observe(parent), s => s.Analyzer.Observe(child)];
        for (var i = 0; i < 25; i++)
        {
            var n = i;
            actions.Add(s => s.Read(parent, offset + 10 + (n * 0.1), $@"{Scenario.Docs}\d{n}.docx"));
        }

        actions.Add(s => s.Write(parent, offset + 20, zip));
        actions.Add(s => s.Read(child, offset + 30, zip, FileCategory.Archive));
        actions.Add(s => s.Analyzer.Observe(s.Connection(child, offset + sendAt, 20_000, port: basePid, first: offset + sendAt)));
        return actions;
    }

    private static Scenario Run(IEnumerable<Action<Scenario>> actions)
    {
        var scenario = new Scenario();
        foreach (var action in actions)
        {
            action(scenario);
        }

        return scenario;
    }

    [Fact]
    public void Volle_Kette_ist_kritisch_mit_Zeitleiste()
    {
        var alert = Run(Chain()).Single();

        Assert.Equal(RiskLevel.Critical, alert.Level);
        Assert.Equal(FullChain, Scenario.Indicators(alert));
        Assert.Equal(100, alert.Score);
        Assert.Equal(Confidence.High, alert.Confidence);
        Assert.Equal(Sender, alert.Program);
        Assert.Equal("Gelesene Daten wurden ins Internet gesendet", alert.Title.De());
        Assert.Equal(StatementKind.Hypothesis, alert.Steps[^1].Kind);
        Assert.Contains(Scenario.Ip, alert.Steps[^1].Text.De(), StringComparison.Ordinal);
        Assert.Equal(2, alert.Steps.Count(step => step.Indicator is null && step.Kind == StatementKind.Observation));
        Assert.Equal(alert.Steps.Select(step => step.TimeUtc).Order(), alert.Steps.Select(step => step.TimeUtc));
        var files = Assert.Single(alert.Steps, step => step.Indicator == K.ManyPersonalFiles);
        Assert.Equal((25, 20), (files.FileCount, files.Files.Count));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Ankunftsreihenfolge_spielt_keine_Rolle(int seed)
    {
        var expected = Run(Chain()).Single();
        var actions = Chain();
        var random = new Random(seed);
        var changed = seed == 0 ? Enumerable.Reverse(actions).ToList() : [.. actions.OrderBy(_ => random.Next())];

        var alert = Run(changed).Single();

        Assert.Equal(expected.Level, alert.Level);
        Assert.Equal(expected.Score, alert.Score);
        Assert.Equal(expected.Steps.Select(s => s.Text), alert.Steps.Select(s => s.Text));
    }

    [Fact]
    public void Schrittweise_Bewertung_endet_in_derselben_Warnung()
    {
        var scenario = new Scenario();
        var at = 50.0;
        foreach (var action in Chain())
        {
            action(scenario);
            scenario.Evaluate(at += 2);
        }

        var alert = Assert.Single(scenario.Alerts.Values);
        Assert.Equal(RiskLevel.Critical, alert.Level);
        Assert.Equal(FullChain, Scenario.Indicators(alert));
    }

    [Fact]
    public void Senden_vor_dem_Lesen_ist_keine_Kette()
    {
        var alert = Run(Chain(sendAt: 5)).Single();

        Assert.DoesNotContain(K.UploadAfterRead, Scenario.Indicators(alert));
        Assert.Equal(RiskLevel.Medium, alert.Level);
    }

    [Fact]
    public void Spaetes_Signaturergebnis_hebt_von_mittel_auf_kritisch()
    {
        var scenario = Run(Chain(Sig.Pending));
        var before = scenario.Single(60);

        var parent = scenario.Process(1, Stealer);
        scenario.Process(2, Sender, parent: parent, created: 25);
        var after = scenario.Single(62);

        Assert.Equal(RiskLevel.Medium, before.Level);
        Assert.Equal(Confidence.Medium, before.Confidence);
        Assert.Equal((before.Id, RiskLevel.Critical), (after.Id, after.Level));
    }

    [Fact]
    public void Gueltige_Signatur_stuft_herab()
    {
        var scenario = Run(Chain(Sig.Pending));
        var before = scenario.Single(60);

        var parent = scenario.Process(1, Stealer, Sig.Valid);
        scenario.Process(2, Sender, Sig.Valid, parent, 25);
        var after = scenario.Single(62);

        Assert.Equal(before.Id, after.Id);
        Assert.Equal(RiskLevel.Information, after.Level);
        Assert.Contains("Nach Abschluss der Programmprüfung herabgestuft.", after.Reason.De(), StringComparison.Ordinal);
    }

    [Fact]
    public void Archivuebergabe_zwischen_Geschwistern_verbindet_die_Vorgaenge()
    {
        var scenario = new Scenario();
        var explorer = scenario.Process(1, @"C:\Windows\explorer.exe", Sig.Valid);
        var packer = scenario.Process(2, Stealer, parent: explorer, created: 1);
        var sender = scenario.Process(3, Sender, parent: explorer, created: 2);
        // Der Leser wird vor dem Schreiber gemeldet.
        scenario.Read(sender, 30, Scenario.Zip.ToUpperInvariant(), FileCategory.Archive);
        scenario.Send(sender, 40, 20_000);
        scenario.ReadDocuments(packer, 10, 25);
        scenario.Write(packer, 20);

        var alert = scenario.Single();

        Assert.Equal(RiskLevel.Critical, alert.Level);
        Assert.Equal(FullChain, Scenario.Indicators(alert));
        Assert.Equal(Sender, alert.Program);
    }

    [Theory]
    [InlineData(@"C:\Program Files\av\scan.exe", true, 30)]
    [InlineData(Scenario.User + @"\sync.exe", true, 30)]
    [InlineData(Sender, false, 700)] // zu spät
    public void Vertraute_oder_spaete_Leser_werden_nicht_verbunden(string reader, bool valid, int readAt)
    {
        var scenario = new Scenario();
        var packer = scenario.Process(2, Stealer);
        var other = scenario.Process(3, reader, valid ? Sig.Valid : Sig.Unsigned);
        scenario.ReadDocuments(packer, 10, 25);
        scenario.Write(packer, 20);
        scenario.Read(other, readAt, Scenario.Zip, FileCategory.Archive);

        var alert = scenario.Single(720);

        Assert.DoesNotContain(K.ArchiveHandover, Scenario.Indicators(alert));
    }

    [Fact]
    public void Wiederholung_erhoeht_die_Anzahl()
    {
        var scenario = Run(Chain());
        var first = scenario.Single(60);

        foreach (var action in Chain(basePid: 11, offset: 100))
        {
            action(scenario);
        }

        var second = scenario.Single(200);

        Assert.Equal(first.Id, second.Id);
        Assert.Equal((1, 2), (first.Occurrences, second.Occurrences));
        Assert.True(second.LastUtc > first.LastUtc);
    }

    [Fact]
    public void Wiederholung_wird_auch_bei_schrittweiser_Bewertung_erkannt()
    {
        var scenario = new Scenario();
        RunStepwise(scenario, Chain(), 0);
        var first = scenario.Alerts.Values.Single();

        RunStepwise(scenario, Chain(basePid: 11, offset: 100), 100);
        var second = Assert.Single(scenario.Alerts.Values);

        Assert.Equal((RiskLevel.Critical, 1), (first.Level, first.Occurrences));
        Assert.Equal((first.Id, RiskLevel.Critical, 2), (second.Id, second.Level, second.Occurrences));
    }

    [Fact]
    public void Gleicher_Ablauf_mit_anderem_Ziel_ist_eine_neue_Warnung()
    {
        var scenario = new Scenario();
        RunStepwise(scenario, Chain(), 0);

        var other = Chain(basePid: 11, offset: 100);
        other.RemoveAt(other.Count - 1);
        var sender = Scenario.Info(12, Sender, created: 125);
        other.Add(s => s.Analyzer.Observe(s.Connection(sender, 140, 20_000, "93.184.216.99", port: 11)));
        RunStepwise(scenario, other, 100);

        Assert.Equal(2, scenario.Alerts.Values.Count(alert => alert.Level == RiskLevel.Critical));
    }

    // Wie im Betrieb: nach jeder Beobachtung bewerten.
    private static void RunStepwise(Scenario scenario, IEnumerable<Action<Scenario>> actions, double at)
    {
        foreach (var action in actions)
        {
            action(scenario);
            scenario.Evaluate(at += 1.5);
        }
    }

    [Fact]
    public void Ohne_Hash_wird_nicht_zusammengefasst()
    {
        var scenario = Run(Chain(Sig.Pending));
        foreach (var action in Chain(Sig.Pending, basePid: 11, offset: 100))
        {
            action(scenario);
        }

        scenario.Evaluate(200);

        Assert.Equal(2, scenario.Alerts.Count);
    }

    [Fact]
    public void Zahlen_werden_hoechstens_alle_60_Sekunden_gemeldet()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Stealer);
        scenario.ReadDocuments(process, 1, 25);
        scenario.Autostart(process, 2);
        var first = Assert.Single(scenario.Evaluate(10));

        scenario.ReadDocuments(process, 11, 30);
        Assert.Empty(scenario.Evaluate(20));
        Assert.Empty(scenario.Evaluate(69));
        var later = Assert.Single(scenario.Evaluate(71));

        Assert.Equal(first.Id, later.Id);
        Assert.Equal(30, later.Steps.Single(s => s.Indicator == K.ManyPersonalFiles).FileCount);
        Assert.Empty(scenario.Evaluate(200));
    }

    [Fact]
    public void Bewertet_hoechstens_einmal_je_Sekunde()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Stealer);
        scenario.Evaluate(1);
        scenario.Autostart(process, 1);

        Assert.Empty(scenario.Evaluate(1.5));
        Assert.Single(scenario.Evaluate(2));
    }

    [Fact]
    public void Mitgestartetes_signiertes_Programm_stuft_nicht_herab()
    {
        var scenario = Run(Chain());
        var before = scenario.Single(60);
        var parent = Scenario.Info(1, Stealer);

        // Erst ungeprüft, dann vertraut, während die Belege das Fenster verlassen.
        scenario.Process(3, Scenario.User + @"\hilfe.exe", Sig.Pending, parent, 700);
        scenario.Autostart(parent, 750);
        scenario.Evaluate(751);
        scenario.Process(3, Scenario.User + @"\hilfe.exe", Sig.Valid, parent, 700);
        scenario.Evaluate(753);

        Assert.Equal((before.Id, RiskLevel.Critical), (Assert.Single(scenario.Alerts.Values).Id, scenario.Alerts[before.Id].Level));
    }

    [Fact]
    public void Nur_teilweise_bestaetigte_Beteiligte_stufen_nicht_herab()
    {
        var scenario = Run(Chain(Sig.Pending));
        var before = scenario.Single(60);

        var parent = scenario.Process(1, Stealer, Sig.Valid);
        scenario.Evaluate(62);
        Assert.Equal(before.Level, scenario.Alerts[before.Id].Level);

        scenario.Process(2, Sender, Sig.Valid, parent, 25);
        scenario.Evaluate(64);
        Assert.Equal(RiskLevel.Information, scenario.Alerts[before.Id].Level);
    }

    [Fact]
    public void Spaetere_Merkmale_bei_niedrigerer_Stufe_gehen_nicht_verloren()
    {
        var scenario = Run(Chain());
        var before = scenario.Single(60);

        scenario.DisableDefender(Scenario.Info(1, Stealer), 800);
        var alert = scenario.Single(801);

        Assert.Equal((before.Level, before.Score), (alert.Level, alert.Score));
        var added = Assert.Single(alert.Steps, step => step.Indicator == IndicatorKind.SecurityChange);
        Assert.Equal(0, added.Points);
        Assert.EndsWith("Außerdem in diesem Vorgang: Sicherheitseinstellung geändert.", alert.Reason.De(), StringComparison.Ordinal);
        Assert.Equal(alert.Score, alert.Steps.Sum(step => step.Points));
    }

    [Fact]
    public void Warnung_schrumpft_nicht_wenn_Fakten_das_Fenster_verlassen()
    {
        var scenario = Run(Chain());
        var full = scenario.Single(60);

        scenario.Autostart(Scenario.Info(1, Stealer), 800);
        scenario.Evaluate(801);
        scenario.Evaluate(900);

        var alert = Assert.Single(scenario.Alerts.Values);
        Assert.Equal(full.Level, alert.Level);
        Assert.Equal([.. FullChain, IndicatorKind.AutostartChange], Scenario.Indicators(alert));
    }

    [Theory]
    [InlineData(GapKind.EventsLost, RiskLevel.High)]
    [InlineData(GapKind.CommandLinesUnavailable, RiskLevel.Critical)]
    public void Ueberwachungsluecke_im_Zeitraum(GapKind kind, RiskLevel expected)
    {
        var scenario = Run(Chain());
        scenario.Analyzer.Observe(new MonitoringGap(Scenario.At(15), kind, 1, OpenSentinel.Core.Text.LocalText.Literal("Lücke")));

        var alert = scenario.Single();

        Assert.Equal(expected, alert.Level);
        Assert.Equal(expected == RiskLevel.High, alert.Caveats.De().Contains("Im Zeitraum gibt es eine Überwachungslücke."));
    }

    [Fact]
    public void Spaet_gemeldete_Luecke_senkt_die_Sicherheit()
    {
        var scenario = Run(Chain());
        scenario.Single(60);

        scenario.Analyzer.Observe(new MonitoringGap(Scenario.At(15), GapKind.EventsDropped, 1, OpenSentinel.Core.Text.LocalText.Literal("Lücke")));
        var alert = scenario.Single(62);

        Assert.Equal((RiskLevel.High, Confidence.Medium), (alert.Level, alert.Confidence));
    }

    [Fact]
    public void Eigener_Prozess_und_fehlender_Schluessel_werden_ignoriert()
    {
        var scenario = new Scenario();
        var own = scenario.Process(9999, Stealer);
        scenario.ReadDocuments(own, 1, 25);
        scenario.Autostart(own, 2);
        scenario.Send(own, 3, 5_000_000);
        scenario.Analyzer.ObserveFile(
            null, Scenario.T0, Scenario.T0, Scenario.Docs + @"\a.docx", "", FileCategory.Document, new FileCounters { Reads = 1 },
            AttributionQuality.Exact);

        Assert.Empty(scenario.Evaluate(10));
        Assert.Equal(0, scenario.Analyzer.ProcessCount);
    }

    [Fact]
    public void PID_Wiederverwendung_trennt_nach_Erstellungszeit()
    {
        var scenario = new Scenario();
        var first = scenario.Process(5, Stealer);
        scenario.ReadDocuments(first, 1, 25);
        var second = scenario.Process(5, Sender, created: 20);
        scenario.Send(second, 30, 5_000_000);

        scenario.Evaluate(40);

        Assert.Equal(2, scenario.Analyzer.ProcessCount);
        Assert.DoesNotContain(K.UploadAfterRead, scenario.Alerts.Values.SelectMany(Scenario.Indicators));
    }

    [Fact]
    public void Beendete_Prozesse_werden_vergessen_Vorfahren_bleiben_solange_Kinder_bekannt_sind()
    {
        var scenario = new Scenario();
        var parent = Scenario.Info(1, Stealer) with { EndedUtc = Scenario.At(5) };
        scenario.Analyzer.Observe(parent);
        var child = scenario.Process(2, Sender, parent: parent, created: 1);

        scenario.Evaluate(1000);
        Assert.Equal(2, scenario.Analyzer.ProcessCount);

        scenario.Analyzer.Observe(child with { EndedUtc = Scenario.At(1001) });
        scenario.Evaluate(2000);
        Assert.Equal(0, scenario.Analyzer.ProcessCount);
    }

    [Fact]
    public void Fakten_verfallen_nach_15_Minuten_Beobachtungszeit()
    {
        var scenario = new Scenario();
        scenario.Autostart(scenario.Process(1, Stealer), 1);

        Assert.Empty(scenario.Evaluate(1000));
    }

    [Fact]
    public void Sammlungen_sind_begrenzt()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Stealer);
        scenario.ReadDocuments(process, 1, 600);
        for (var i = 0; i < 60; i++)
        {
            scenario.Read(process, 70, $@"{Scenario.User}\k{i}.pem", FileCategory.Credential);
        }

        var alert = scenario.Single();

        var files = alert.Steps.Single(s => s.Indicator == K.ManyPersonalFiles);
        Assert.Equal((500, 20), (files.FileCount, files.Files.Count));
        Assert.Contains("mindestens 500", files.Text.De(), StringComparison.Ordinal);
        Assert.Equal(50, alert.Steps.Single(s => s.Indicator == K.CredentialAccess).FileCount);
    }

    [Fact]
    public void Prozesstabelle_ist_begrenzt()
    {
        var scenario = new Scenario();
        for (var i = 0; i <= BehaviorAnalyzer.MaxProcesses; i++)
        {
            scenario.Process(i + 10_000, Stealer, created: i * 0.001);
        }

        Assert.InRange(scenario.Analyzer.ProcessCount, 1, BehaviorAnalyzer.MaxProcesses);
    }

    [Fact]
    public void Grundlage_meldet_nur_Aenderungen_und_hoechstens_stuendlich()
    {
        var scenario = new Scenario();
        scenario.Process(1, Stealer);

        var first = scenario.Analyzer.TakeBaseline();
        scenario.Process(2, Stealer, created: 60);
        var soon = scenario.Analyzer.TakeBaseline();
        scenario.Process(3, Stealer, created: 7200);
        var later = scenario.Analyzer.TakeBaseline();

        Assert.Equal([BaselineKind.Start, BaselineKind.Program], first.Select(e => e.Kind).Order());
        Assert.Empty(soon);
        Assert.Equal(Scenario.At(7200), Assert.Single(later).LastUtc);
    }

    [Fact]
    public void Ziele_werden_auch_in_der_Lernzeit_aufgezeichnet()
    {
        var scenario = new Scenario();
        scenario.Send(scenario.Process(1, Stealer), 1, 100, host: "Example.COM");
        scenario.Evaluate(2);

        var entry = Assert.Single(scenario.Analyzer.TakeBaseline(), e => e.Kind == BaselineKind.Destination);
        Assert.Equal((Stealer.ToLowerInvariant(), "example.com"), (entry.Program, entry.Target));
    }

    [Fact]
    public void Unerhebliche_Dateizugriffe_kosten_keine_Allokation()
    {
        var scenario = new Scenario();
        var key = scenario.Process(1, Stealer).Key;
        var counters = new FileCounters { Opens = 1, Reads = 1, Writes = 1 };
        var time = Scenario.T0;
        void Observe() => scenario.Analyzer.ObserveFile(
            key, time, time, @"C:\x\y.log", "", FileCategory.Other, counters, AttributionQuality.Exact);
        Observe();

        var before = GC.GetAllocatedBytesForCurrentThread();
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 1_000_000; i++)
        {
            Observe();
        }

        watch.Stop();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        TestContext.Current.TestOutputHelper!.WriteLine($"1 Mio. Aufrufe: {watch.Elapsed.TotalMilliseconds:F1} ms");

        Assert.InRange(allocated, 0, 1000);
    }
}
