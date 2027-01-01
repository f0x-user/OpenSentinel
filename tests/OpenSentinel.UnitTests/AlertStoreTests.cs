using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class AlertStoreTests : IDisposable
{
    private static readonly DateTime Now = DateTime.UtcNow;
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Alert_is_stored_completely_and_replaced_by_its_id()
    {
        using var store = Open();
        var alert = Alert(RiskLevel.High);

        store.Save([], [], alerts: [alert]);

        Assert.Equivalent(alert, Assert.Single(store.ReadAlerts()), strict: true);
        var withdrawn = alert with { Level = RiskLevel.Information, Occurrences = 3, Steps = [], Caveats = [] };
        store.Save([], [], alerts: [withdrawn]);
        Assert.Equivalent(withdrawn, Assert.Single(store.ReadAlerts()), strict: true);
    }

    [Fact]
    public void Long_texts_are_shortened_and_low_alerts_are_limited_by_size()
    {
        using var store = Open();
        var path = new string('ü', 30_000);
        var step = new AlertStep(
            Now, StatementKind.Observation, IndicatorKind.ManyPersonalFiles, 15, null, path, LocalText.Literal(path), [.. Enumerable.Repeat(path, 20)], 20,
            path, null, AttributionQuality.Exact);
        var high = Alert(RiskLevel.High) with { LastUtc = Now.AddHours(-1) };
        // Zufällige Texte, denn gleiche würden auf fast nichts komprimiert.
        var random = new Random(1);
        string Text() => random.GetString("abcdefghijklmnopqrstuvwxyzäöüß0123456789", 2000);
        var low = Enumerable.Range(0, 400)
            .Select(i => Alert(RiskLevel.Low) with
            {
                LastUtc = Now.AddSeconds(i),
                Program = path,
                Steps = [.. Enumerable.Range(0, 80).Select(_ => step with { Text = LocalText.Literal(Text()), Target = Text() })],
            })
            .ToArray();

        store.Save([], [], alerts: [high, .. low]);

        var kept = store.ReadAlerts();
        Assert.Contains(kept, alert => alert.Id == high.Id);
        Assert.InRange(kept.Count, 2, low.Length);
        Assert.Contains(kept, alert => alert.Id == low[^1].Id);
        Assert.DoesNotContain(kept, alert => alert.Id == low[0].Id);
        Assert.All(kept, alert => Assert.True(alert.Program.Length <= ProcessStore.MaxAlertText));
        Assert.All(kept.Where(alert => alert.Level == RiskLevel.Low), alert => Assert.Equal(80, alert.Steps.Count));
        // 5 MiB sind der Anteil bei 100 MiB: Keine einzelne Warnung belegt mehr als einen kleinen Teil davon.
        Assert.True(kept.Count > 50, $"Nur {kept.Count} Warnungen behalten.");
        var gap = Assert.Single(store.ReadGaps(), gap => gap.Kind == GapKind.StateEvicted);
        Assert.Equal(low.Length + 1 - kept.Count, gap.Count);
    }

    [Fact]
    public void Alerts_are_read_oldest_first_and_without_writing()
    {
        var older = Alert(RiskLevel.Low) with { CreatedUtc = Now.AddMinutes(-5) };
        var newer = Alert(RiskLevel.Low);
        using (var store = Open())
        {
            store.Save([], [], alerts: [newer, older]);
        }

        var before = File.ReadAllBytes(_temp.File(ProcessStore.FileName));

        Assert.Equal([older.Id, newer.Id], AlertReader.Read(_temp.Path).Select(alert => alert.Id));

        Assert.Equal(before, File.ReadAllBytes(_temp.File(ProcessStore.FileName)));
    }

    [Fact]
    public void Reader_works_while_the_store_is_open()
    {
        using var store = Open();
        store.Save([], [], alerts: [Alert(RiskLevel.High)]);

        Assert.Single(AlertReader.Read(_temp.Path));
    }

    [Fact]
    public void Reader_returns_nothing_for_an_older_schema_and_does_not_migrate()
    {
        using (Open())
        {
        }

        Execute("DROP TABLE alerts; DROP TABLE baseline; DROP TABLE settings; DROP TABLE configuration_changes; PRAGMA user_version = 3;");

        Assert.Empty(AlertReader.Read(_temp.Path));
        Assert.Equal(3L, Execute("PRAGMA user_version"));
    }

    [Fact]
    public void Reader_rejects_a_newer_schema()
    {
        Execute("PRAGMA user_version = 99");

        var exception = Assert.Throws<StorageException>(() => AlertReader.Read(_temp.Path));

        Assert.Contains("neueren Version", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Schema_3_is_migrated_and_keeps_its_data()
    {
        using (var current = Open())
        {
            current.Save([new ProcessInfo { Key = new ProcessKey(7, Now) }], []);
        }

        Execute("DROP TABLE alerts; DROP TABLE baseline; DROP TABLE settings; DROP TABLE configuration_changes; PRAGMA user_version = 3;");

        using var store = Open();

        Assert.Equal(7, Assert.Single(store.ReadProcesses()).Key.ProcessId);
        store.Save([], [], alerts: [Alert(RiskLevel.High)], baseline: [Entry("a", Now)]);
        Assert.Single(store.ReadAlerts());
        Assert.Single(store.ReadBaseline());
        Assert.Equal(9L, Execute("PRAGMA user_version"));
    }

    [Fact]
    public void Baseline_keeps_the_first_and_the_last_time()
    {
        using var store = Open();
        store.Save([], [], baseline: [Entry("a", Now)]);

        store.Save([], [], baseline: [Entry("a", Now) with { FirstUtc = Now.AddMinutes(-1), LastUtc = Now.AddMinutes(-1) }]);
        store.Save([], [], baseline: [Entry("a", Now) with { LastUtc = Now.AddMinutes(1) }]);

        Assert.Equal(Entry("a", Now) with { FirstUtc = Now.AddMinutes(-1), LastUtc = Now.AddMinutes(1) }, Assert.Single(store.ReadBaseline()));
    }

    [Fact]
    public void Retention_depends_on_the_level_and_keeps_the_first_start()
    {
        using var store = Open();
        var alerts = new[] { RiskLevel.Information, RiskLevel.Low, RiskLevel.Medium, RiskLevel.High, RiskLevel.Critical }
            .Select(level => Alert(level) with { LastUtc = Now.AddDays(-8) })
            .Append(Alert(RiskLevel.High) with { LastUtc = Now.AddDays(-366) })
            .Append(Alert(RiskLevel.Low) with { LastUtc = Now.AddDays(-6) })
            .ToArray();
        var start = new BaselineEntry(BaselineKind.Start, "", "", Now.AddDays(-400), Now.AddDays(-400));
        store.Save([], [], alerts: alerts, baseline: [start, Entry("alt", Now.AddDays(-8)), Entry("neu", Now.AddDays(-6))]);

        store.ApplyRetention(Now);

        Assert.Equal(
            [RiskLevel.Low, RiskLevel.High, RiskLevel.Critical],
            store.ReadAlerts().Select(alert => alert.Level).Order());
        Assert.Equal(["", "neu"], store.ReadBaseline().Select(entry => entry.Program).Order());
    }

    [Fact]
    public void Number_of_alerts_is_limited_separately_and_the_oldest_go_first()
    {
        using var store = Open();
        var severe = Alert(RiskLevel.High) with { LastUtc = Now.AddDays(-1) };
        var medium = Enumerable.Range(0, ProcessStore.MaxMediumAlerts + 3)
            .Select(i => Alert(RiskLevel.Medium) with { LastUtc = Now.AddSeconds(i), Steps = [] })
            .ToArray();

        store.Save([], [], alerts: [severe, .. medium]);

        var kept = store.ReadAlerts().Select(alert => alert.Id).ToHashSet();
        Assert.Equal(ProcessStore.MaxMediumAlerts + 1, kept.Count);
        Assert.Contains(severe.Id, kept);
        Assert.DoesNotContain(medium[2].Id, kept);
        Assert.Contains(medium[3].Id, kept);
    }

    [Fact]
    public void Severe_alerts_have_their_own_limit()
    {
        using var store = Open();
        var severe = Enumerable.Range(0, ProcessStore.MaxHighAlerts + 1)
            .Select(i => Alert(RiskLevel.Critical) with { LastUtc = Now.AddSeconds(i), Steps = [] })
            .ToArray();

        store.Save([], [], alerts: severe);

        var kept = store.ReadAlerts();
        Assert.Equal(ProcessStore.MaxHighAlerts, kept.Count);
        Assert.DoesNotContain(kept, alert => alert.Id == severe[0].Id);
    }

    [Fact]
    public void Number_of_baseline_entries_is_limited()
    {
        using var store = Open();
        var start = new BaselineEntry(BaselineKind.Start, "", "", Now.AddDays(-400), Now.AddDays(-400));
        var entries = Enumerable.Range(0, ProcessStore.MaxBaselineEntries + 5).Select(i => Entry($"p{i}", Now.AddMilliseconds(i)));
        store.Save([], [], baseline: [start, .. entries]);

        store.ApplyRetention(Now);

        var kept = store.ReadBaseline();
        Assert.Equal(ProcessStore.MaxBaselineEntries, kept.Count);
        Assert.Contains(kept, entry => entry.Kind == BaselineKind.Start);
        Assert.DoesNotContain(kept, entry => entry.Program == "p0");
    }

    [Fact]
    public void Size_limit_never_deletes_alerts()
    {
        using var store = new ProcessStore(_temp.Path, 64 * 1024, 7, TimeProvider.System);
        var alerts = Enumerable.Range(0, 200).Select(_ => Alert(RiskLevel.Low)).ToArray();

        store.Save([], [], alerts: alerts);

        Assert.Equal(200, store.ReadAlerts().Count);
    }

    private ProcessStore Open() => new(_temp.Path, 100 * 1024 * 1024, 7, TimeProvider.System);

    private static BaselineEntry Entry(string program, DateTime time) => new(BaselineKind.Program, program, "hash", time, time);

    private static LocalText L(string text) => LocalText.Literal(text);

    private static Alert Alert(RiskLevel level)
    {
        var process = new ProcessKey(5, Now.AddMinutes(-3));
        var step = new AlertStep(
            Now.AddMinutes(-2), StatementKind.Inference, IndicatorKind.UploadAfterRead, 30, process, @"C:\a.exe", L("Text „ü“"),
            [@"C:\x.docx"], 25, "93.184.216.34", 4096, AttributionQuality.Exact);
        var start = new AlertStep(
            Now.AddMinutes(-3), StatementKind.Observation, null, 0, null, "PID 5", L("Prozess gestartet."), [], 0, null, null,
            AttributionQuality.Unknown);
        return new Alert(
            Guid.NewGuid(), Now, Now.AddMinutes(-3), Now, level, Confidence.Medium, 75, L("Titel"), process, @"C:\a.exe", L("Grund"),
            [start, step], [L("Einschränkung")], 1);
    }

    private object? Execute(string sql)
    {
        using var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}
