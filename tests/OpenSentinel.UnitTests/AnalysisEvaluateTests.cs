using System.Diagnostics;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.UnitTests;

public class AnalysisEvaluateTests
{
    private const string Tool = Scenario.User + @"\Downloads\tool.exe";

    [Fact]
    public void Erzwungene_Bewertung_wartet_nicht()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.Autostart(process, 1);
        scenario.Evaluate(2);
        scenario.DisableDefender(process, 2);

        // Innerhalb derselben Sekunde.
        Assert.Empty(scenario.Analyzer.Evaluate(Scenario.At(2.1)));

        Assert.NotEmpty(scenario.Analyzer.Evaluate(Scenario.At(2.2), force: true));
    }

    [Fact]
    public void Erzwungene_Bewertung_meldet_zurueckgehaltene_Zahlen()
    {
        var scenario = new Scenario();
        var process = scenario.Process(1, Tool);
        scenario.ReadDocuments(process, 1, 25);
        scenario.Send(process, 2, 100_000);
        var first = Assert.Single(scenario.Evaluate(3));
        // Nur die Menge wächst: Das wird sonst erst nach 60 s gemeldet.
        scenario.Send(process, 4, 100_000);
        Assert.Empty(scenario.Evaluate(5));

        var forced = Assert.Single(scenario.Analyzer.Evaluate(Scenario.At(5.1), force: true));

        Assert.Equal(first.Id, forced.Id);
        Assert.True(Bytes(forced) > Bytes(first));

        static long Bytes(Alert alert) => alert.Steps.Single(step => step.Indicator == IndicatorKind.UploadAfterRead).Bytes!.Value;
    }

    [Fact]
    public void Archiv_von_aussen_stoert_einen_vollen_Vorgang_nicht()
    {
        var scenario = new Scenario();
        var root = scenario.Process(1, Tool);
        for (var i = 1; i < OperationBuilder.MaxMembers + 10; i++)
        {
            scenario.Process(10 + i, Tool, parent: root, created: 0.001 * i);
        }

        var writer = scenario.Process(2, Scenario.User + @"\packer.exe", created: 20);
        scenario.Write(writer, 21);
        scenario.Autostart(writer, 22);
        scenario.Read(root, 23, Scenario.Zip, FileCategory.Archive);
        scenario.Autostart(root, 24);

        scenario.Evaluate(30);

        Assert.Null(scenario.Analyzer.TakeFailure());
        // Beide Vorgänge werden bewertet, der des Schreibers ab seiner eigenen Änderung.
        Assert.Equal([Scenario.At(22), Scenario.At(24)], scenario.Alerts.Values.Select(alert => alert.FirstUtc).Order());
    }

    [Fact]
    public void Fehler_in_einem_Vorgang_verhindert_die_uebrigen_nicht()
    {
        var scenario = new Scenario();
        scenario.Evaluate(0);
        // Vor diesem Zeitpunkt lässt sich kein Fenster berechnen.
        var early = DateTime.MinValue.AddMinutes(1);
        var broken = new ProcessInfo { Key = new ProcessKey(7, early), ImagePath = Tool };
        scenario.Analyzer.Observe(broken);
        scenario.Analyzer.ObserveRegistry(
            broken.Key, early, @"HKU\x\Software\Microsoft\Windows\CurrentVersion\Run", "x", RegistryCategory.Autostart,
            new RegistryCounters { SetValues = 1 }, AttributionQuality.Exact);
        var process = scenario.Process(1, Tool);
        scenario.Autostart(process, 1);

        var alert = Assert.Single(scenario.Evaluate(2));

        Assert.Equal(process.Key, alert.Process);
        Assert.IsType<ArgumentOutOfRangeException>(scenario.Analyzer.TakeFailure());
        Assert.Null(scenario.Analyzer.TakeFailure());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Laufzeit_bei_5000_Prozessen_in_einem_Baum(bool everyProcessSendsAndPacks)
    {
        var scenario = new Scenario();
        var tree = new List<ProcessInfo> { scenario.Process(1, Tool) };
        for (var i = 1; i < 5000; i++)
        {
            tree.Add(scenario.Process(1 + i, Tool, parent: tree[(i - 1) / 8], created: i * 0.001));
        }

        for (var i = 0; i < tree.Count; i++)
        {
            var process = tree[i];
            scenario.Read(process, 10, $@"{Scenario.Docs}\{i}.docx");
            scenario.Read(process, 11, $@"{Scenario.Docs}\{i}.pdf", FileCategory.Pdf);
            scenario.Autostart(process, 12);
            if (everyProcessSendsAndPacks)
            {
                // Ungünstigster Fall: je Prozess ein eigenes Archiv und ein eigenes Ziel.
                scenario.Write(process, 13, $@"{Scenario.User}\{i}.zip");
                scenario.Send(process, 14, 2000, $"93.{i / 250}.{i % 250}.1");
            }
        }

        var watch = Stopwatch.StartNew();
        var alerts = scenario.Analyzer.Evaluate(Scenario.At(60));
        watch.Stop();

        // Ohne Zeitgrenze, nur zum Berichten.
        TestContext.Current.TestOutputHelper?.WriteLine(
            $"Evaluate, 5000 Prozesse, Archive und Ziele {everyProcessSendsAndPacks}: {watch.ElapsedMilliseconds} ms");
        Console.WriteLine($"Evaluate 5000 ({everyProcessSendsAndPacks}): {watch.ElapsedMilliseconds} ms");
        Assert.Single(alerts);
    }
}
