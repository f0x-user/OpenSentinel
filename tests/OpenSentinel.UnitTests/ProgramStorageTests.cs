using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

/// <summary>Obergrenzen je Stufe, Merkdauer der Merkmale und Reihenfolge der Zusammenfassungen.</summary>
public sealed class ProgramStorageTests : IDisposable
{
    private static readonly DateTime Now = DateTime.UtcNow;
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Theory]
    [InlineData(RiskLevel.Information, ProcessStore.MaxInformationAlerts)]
    [InlineData(RiskLevel.Low, ProcessStore.MaxLowAlerts)]
    [InlineData(RiskLevel.Medium, ProcessStore.MaxMediumAlerts)]
    public void Jede_Stufe_hat_eine_eigene_Obergrenze(RiskLevel level, int limit)
    {
        using var store = Open();
        RiskLevel[] others = [RiskLevel.Information, RiskLevel.Low, RiskLevel.Medium, RiskLevel.High];
        var kept = others.Where(other => other != level).Select(other => Alert(other, Now.AddDays(-2))).ToArray();
        var flood = Enumerable.Range(0, limit + 2).Select(i => Alert(level, Now.AddSeconds(i - 10_000))).ToArray();

        store.Save([], [], alerts: [.. kept, .. flood]);

        var ids = store.ReadAlerts().Select(alert => alert.Id).ToHashSet();
        Assert.Equal(limit + kept.Length, ids.Count);
        Assert.All(kept, alert => Assert.Contains(alert.Id, ids));
        Assert.DoesNotContain(flood[1].Id, ids);
        Assert.Contains(flood[2].Id, ids);
    }

    [Fact]
    public void Gemerkte_Merkmale_bleiben_180_Tage_unabhaengig_von_der_Aufbewahrung()
    {
        using var store = Open();
        store.Save([], [], baseline:
        [
            Feature("neu", Now.AddDays(-179)),
            Feature("alt", Now.AddDays(-181)),
            new BaselineEntry(BaselineKind.Program, "kurz", "h", Now.AddDays(-8), Now.AddDays(-8)),
        ]);

        store.ApplyRetention(Now);

        Assert.Equal(["neu"], store.ReadBaseline().Select(entry => entry.Program));
    }

    [Fact]
    public void Gemerkte_Merkmale_haben_eine_eigene_Obergrenze()
    {
        using var store = Open();
        var other = new BaselineEntry(BaselineKind.Program, "programm", "h", Now.AddDays(-1), Now.AddDays(-1));
        var features = Enumerable.Range(0, ProcessStore.MaxFeatureEntries + 3).Select(i => Feature($"p{i}", Now.AddMilliseconds(i)));
        store.Save([], [], baseline: [other, .. features]);

        store.ApplyRetention(Now);

        var kept = store.ReadBaseline();
        Assert.Equal(ProcessStore.MaxFeatureEntries + 1, kept.Count);
        Assert.Contains(kept, entry => entry.Program == "programm");
        Assert.DoesNotContain(kept, entry => entry.Program == "p2");
    }

    [Fact]
    public void Zusammenfassungen_waehlen_offene_dann_hoehere_Stufen_zuerst()
    {
        var medium = Alert(RiskLevel.Medium, Now.AddDays(-3));
        var low = Alert(RiskLevel.Low, Now.AddDays(-2));
        var information = Enumerable.Range(0, HistoryReader.MaxAlerts)
            .Select(i => Alert(RiskLevel.Information, Now.AddSeconds(i - 5000)))
            .ToArray();
        using var store = Open();
        // Über die Obergrenze für Informationen hinaus, damit mehr als 1000 Warnungen gespeichert sind.
        var critical = Enumerable.Range(0, HistoryReader.MaxAlerts - 2).Select(i => Alert(RiskLevel.High, Now.AddSeconds(i - 9000))).ToArray();
        store.Save([], [], alerts: [medium, low, .. information, .. critical]);

        using var reader = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));
        var result = reader.ReadAlertSummaries();

        Assert.True(result.IsTruncated);
        var ids = result.Alerts.Select(alert => alert.Id).ToHashSet();
        Assert.Contains(medium.Id, ids);
        Assert.Contains(low.Id, ids);
        Assert.DoesNotContain(result.Alerts, alert => alert.Level == RiskLevel.Information);
        Assert.Equal(result.Alerts.OrderByDescending(alert => alert.LastUtc).Select(alert => alert.Id), result.Alerts.Select(alert => alert.Id));
    }

    [Fact]
    public void Nur_ein_hoeherer_Zaehler_aendert_die_Revision()
    {
        using var store = Open();
        var alert = Alert(RiskLevel.Information, Now);
        store.Save([], [], alerts: [alert]);
        string Revision()
        {
            using var reader = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));
            return reader.ReadAlertSummaries().Revision;
        }

        var before = Revision();
        store.Save([], [], alerts: [alert with { Occurrences = 2 }]);

        Assert.NotEqual(before, Revision());
        Assert.Equal(2, store.ReadAlert(alert.Id)!.Occurrences);
        Assert.Null(store.ReadAlert(Guid.NewGuid()));
    }

    private ProcessStore Open() => new(_temp.Path, 500 * 1024 * 1024, 7, TimeProvider.System);

    private static BaselineEntry Feature(string program, DateTime time) =>
        new(BaselineKind.ProgramCredentials, program, "", time, time);

    private static Alert Alert(RiskLevel level, DateTime last) => new(
        Guid.NewGuid(), last, last, last, level, Confidence.High, 0, LocalText.Literal("Titel"), new ProcessKey(1, last),
        @"C:\x\a.exe", LocalText.Literal("Grund"), [], [], 1);
}
