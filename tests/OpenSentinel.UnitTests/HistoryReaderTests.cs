using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class HistoryReaderTests : IDisposable
{
    private static readonly DateTime Now = Minute(DateTime.UtcNow);
    private static readonly ProcessKey Key = new(7, Now.AddMinutes(-10));
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    private readonly TempDirectory _temp = new();
    private readonly ProcessStore _store;

    public HistoryReaderTests() => _store = new ProcessStore(_temp.Path, 100 * 1024 * 1024, 7, TimeProvider.System);

    public void Dispose()
    {
        _store.Dispose();
        _temp.Dispose();
    }

    [Fact]
    public void Timeline_contains_every_kind_newest_first()
    {
        Fill();
        _store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "1" }, Now);
        _store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "2" }, Now);
        using var reader = Open();

        var result = reader.ReadTimeline(Request());

        Assert.False(result.IsTruncated);
        Assert.Equal(Enum.GetValues<TimelineKind>(), result.Entries.Select(entry => entry.Kind).Order());
        Assert.Equal(result.Entries.OrderByDescending(entry => entry.TimeUtc), result.Entries);
        var file = Assert.Single(result.Entries, entry => entry.Kind == TimelineKind.File);
        Assert.Equal((@"C:\Programme\ä.exe", "geschrieben, Lesen angefordert", @"C:\100%\a_b.txt", 7),
            (file.Program, file.Action.De(), file.Target.De(), file.ProcessId));
        Assert.Equal("1.500 Bytes gelesen, 20 Bytes geschrieben", file.Detail.De());
        var connection = Assert.Single(result.Entries, entry => entry.Kind == TimelineKind.Connection);
        Assert.Equal(("TCP ausgehend", "ziel.example ([2001:db8::1]:443)"), (connection.Action.De(), connection.Target.De()));
        var alert = Assert.Single(result.Entries, entry => entry.Kind == TimelineKind.Alert);
        Assert.Equal(RiskLevel.High, alert.Level);
        Assert.NotNull(alert.AlertId);
        Assert.Contains("„1“ → „2“", Assert.Single(result.Entries, entry => entry.Kind == TimelineKind.Configuration).Detail.De(), StringComparison.Ordinal);
    }

    [Fact]
    public void Timeline_uses_the_singular_for_one_byte()
    {
        _store.Save(
            [],
            [],
            [
                new FileActivity(
                    new ActivityKey(7, Key.CreatedUtc, Now, @"C:\a.txt", "", "", AttributionQuality.Exact, false),
                    FileCategory.Document, new FileCounters { Reads = 1, BytesRead = 1, Writes = 1, BytesWritten = 1 }),
            ],
            [],
            [
                new NetworkConnection(
                    7, Key.CreatedUtc, Now, NetworkProtocol.Tcp, "::1", 5000, "2001:db8::1", 443, AttributionQuality.Exact,
                    ConnectionDirection.Outbound, Now, Now, null, false, 1, 2, 1, 1, null),
            ],
            []);
        using var reader = Open();

        var entries = reader.ReadTimeline(Request([TimelineKind.File, TimelineKind.Connection])).Entries;

        Assert.Equal(
            ["1 Byte gelesen, 1 Byte geschrieben", "1 Byte gesendet, 2 empfangen"],
            entries.OrderBy(entry => entry.Kind).Select(entry => entry.Detail.De()));
    }

    [Theory]
    [InlineData("100%", 1)]
    [InlineData("a_b", 1)]
    [InlineData("axb", 0)]
    [InlineData("%", 1)]
    [InlineData("' OR 1=1 --", 0)]
    [InlineData("  A_B.TXT ", 1)]
    [InlineData(" ", 1)]
    public void Search_is_literal(string search, int expected)
    {
        Fill();
        using var reader = Open();

        Assert.Equal(expected, reader.ReadTimeline(Request([TimelineKind.File]) with { Search = search }).Entries.Count);
    }

    [Fact]
    public void Timeline_is_limited_to_process_and_time()
    {
        Fill();
        using var reader = Open();

        Assert.Empty(reader.ReadTimeline(Request() with { Process = new ProcessKey(7, Now) }).Entries);
        var own = reader.ReadTimeline(Request() with { Process = Key }).Entries;
        Assert.Equal(7, own.Count);
        Assert.DoesNotContain(own, entry => entry.Kind == TimelineKind.Gap);
        Assert.Empty(reader.ReadTimeline(Request() with { FromUtc = Now.AddHours(1), ToUtc = Now.AddHours(2) }).Entries);
        var limited = reader.ReadTimeline(Request() with { Limit = 2 });
        Assert.True(limited.IsTruncated);
        Assert.Equal(2, limited.Entries.Count);
    }

    [Fact]
    public void Summary_and_running_processes()
    {
        Fill();
        var running = new ProcessInfo { Key = new ProcessKey(8, Now), ParentKey = Key, ImagePath = new string('x', 5000) };
        _store.Save([running], []);
        using var reader = Open();

        var summary = reader.ReadSummary(DateTime.UtcNow);
        var process = Assert.Single(reader.ReadRunningProcesses().Processes);

        Assert.Equal((1, 1), (summary.RunningProcesses, summary.GapsLastDay));
        Assert.Equal(new AlertCount(RiskLevel.High, 1, 1), Assert.Single(summary.Alerts));
        Assert.True(summary.Bytes > 0);
        Assert.Equal(running.Key, process.Key);
        Assert.Equal(Key, process.ParentKey);
        Assert.Equal(1024, process.ImagePath!.Length);
    }

    [Fact]
    public void Process_details_contain_only_its_newest_activity()
    {
        Fill();
        var other = new ProcessKey(7, Now);
        _store.Save(
            [new ProcessInfo { Key = other }],
            [],
            [.. Enumerable.Range(0, 310).Select(i => File(other, Now.AddMinutes(-i), $"{i}"))]);
        using var reader = Open();

        var details = reader.ReadProcessDetails(Key)!;
        var limited = reader.ReadProcessDetails(other)!;

        // Anders als in der Zeitleiste steht hier auch die Sammelzeile.
        Assert.Equal((1, 1, 2, 1, false),
            (details.Connections.Count, details.DnsQueries.Count, details.Files.Count, details.Registry.Count, details.IsTruncated));
        Assert.Equal("--geheim ***", details.Process.CommandLine);
        Assert.True(limited.IsTruncated);
        Assert.Equal(HistoryReader.MaxDetailRows, limited.Files.Count);
        Assert.Equal("0", limited.Files[0].Key.Path);
        Assert.Empty(limited.Connections);
        Assert.Null(reader.ReadProcessDetails(new ProcessKey(99, Now)));
    }

    [Fact]
    public void Acknowledgement_needs_the_current_level_and_ends_with_a_rise()
    {
        var alert = Alert(RiskLevel.High);
        _store.Save([], [], alerts: [alert]);
        var before = Summary().AlertsRevision;

        Assert.Equal(AcknowledgeResult.Rejected, _store.Acknowledge(alert.Id, RiskLevel.Medium, Now));
        Assert.Equal(AcknowledgeResult.Rejected, _store.Acknowledge(Guid.NewGuid(), RiskLevel.Critical, Now));
        Assert.Null(Acknowledged());
        Assert.Equal(AcknowledgeResult.Acknowledged, _store.Acknowledge(alert.Id, RiskLevel.High, Now));
        Assert.Equal(AcknowledgeResult.AlreadyAcknowledged, _store.Acknowledge(alert.Id, RiskLevel.High, Now.AddMinutes(1)));

        // Der erste Zeitpunkt bleibt, auch bei einem neuen Stand gleicher Stufe.
        _store.Save([], [], alerts: [alert with { Occurrences = 2 }]);
        Assert.Equal(Now, Acknowledged());
        Assert.NotEqual(before, Summary().AlertsRevision);
        Assert.Equal(0, Assert.Single(Summary().Alerts).Open);

        // Mehr Punkte heißt: Ein Merkmal kam hinzu.
        _store.Save([], [], alerts: [alert with { Score = alert.Score + 10 }]);
        Assert.Null(Acknowledged());

        _store.Acknowledge(alert.Id, RiskLevel.High, Now);
        _store.Save([], [], alerts: [alert with { Score = alert.Score + 10, Level = RiskLevel.Critical }]);
        Assert.Null(Acknowledged());

        StorageSummary Summary()
        {
            using var reader = Open();
            return reader.ReadSummary(DateTime.UtcNow);
        }

        DateTime? Acknowledged()
        {
            using var reader = Open();
            var details = reader.ReadAlert(alert.Id)!;
            Assert.Equal(details.AcknowledgedUtc, Assert.Single(reader.ReadAlertSummaries().Alerts).AcknowledgedUtc);
            return details.AcknowledgedUtc;
        }
    }

    [Theory]
    [InlineData("cdn1.anbieter.example", "cdn2.anbieter.example", false)]
    [InlineData("cdn1.anbieter.example", "abfluss.invalid", true)]
    [InlineData("93.184.216.34", "93.184.216.35", true)]
    public void A_new_destination_reopens_an_acknowledged_alert_without_more_points(string known, string target, bool reopened)
    {
        var alert = Alert(RiskLevel.Medium) with { Steps = [Step(known)] };
        _store.Save([], [], alerts: [alert]);
        _store.Acknowledge(alert.Id, RiskLevel.Medium, Now);

        _store.Save([], [], alerts: [alert]);
        Assert.NotNull(Acknowledged());

        _store.Save([], [], alerts: [alert with { Steps = [.. alert.Steps, Step(target)] }]);
        Assert.Equal(reopened, Acknowledged() is null);

        DateTime? Acknowledged()
        {
            using var reader = Open();
            return reader.ReadAlert(alert.Id)!.AcknowledgedUtc;
        }

        static AlertStep Step(string host) => new(
            Now, StatementKind.Inference, IndicatorKind.NewDestination, 10, Key, @"C:\a.exe", LocalText.Literal("Ziel"), [], 0, host, 5000,
            AttributionQuality.Exact);
    }

    [Fact]
    public void Open_alerts_are_never_displaced_by_acknowledged_ones()
    {
        var open = Alert(RiskLevel.Low) with { LastUtc = Now.AddHours(-5) };
        var others = Enumerable.Range(0, HistoryReader.MaxAlerts + 1).Select(_ => Alert(RiskLevel.High)).ToArray();
        _store.Save([], [], alerts: [open, .. others]);
        foreach (var alert in others)
        {
            _store.Acknowledge(alert.Id, RiskLevel.High, Now);
        }

        using var reader = Open();
        var result = reader.ReadAlertSummaries();

        Assert.True(result.IsTruncated);
        Assert.Equal(HistoryReader.MaxAlerts, result.Alerts.Count);
        Assert.Equal(open.Id, result.Alerts[^1].Id);
    }

    [Fact]
    public void Configuration_changes_are_recorded_from_the_second_start()
    {
        Assert.Empty(_store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "1", ["b"] = "x" }, Now));
        Assert.Empty(_store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "1", ["b"] = "x" }, Now));
        Assert.Equal(["a", "c"], _store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "2", ["b"] = "x", ["c"] = "" }, Now).Order());
        Assert.Empty(_store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "2", ["b"] = "x", ["c"] = "" }, Now));
    }

    [Fact]
    public void Long_queries_are_interrupted()
    {
        for (var batch = 0; batch < 3; batch++)
        {
            var number = batch;
            _store.Save([], [], [.. Enumerable.Range(0, 10_000).Select(i => File(Key, Now, $"{number}-{i}"))]);
        }

        using var reader = new HistoryReader(_temp.Path, TimeSpan.FromMilliseconds(-1));

        Assert.Throws<TimeoutException>(() => reader.ReadTimeline(Request([TimelineKind.File]) with { Search = "gibt es nicht" }));
    }

    [Fact]
    public void Missing_database_is_reported_and_not_created()
    {
        using var empty = new TempDirectory();

        Assert.Throws<StorageException>(() => new HistoryReader(empty.Path, Limit));
        Assert.Empty(Directory.GetFiles(empty.Path));
    }

    private static DateTime Minute(DateTime time) => time.AddTicks(-(time.Ticks % TimeSpan.TicksPerMinute));

    private HistoryReader Open() => new(_temp.Path, Limit);

    private static TimelineRequest Request(IReadOnlyList<TimelineKind>? kinds = null) =>
        new(Now.AddHours(-1), Now.AddMinutes(5), kinds ?? Enum.GetValues<TimelineKind>(), null, null, 1000);

    private void Fill() => _store.Save(
        [
            new ProcessInfo { Key = Key, ImagePath = @"C:\Programme\ä.exe", CommandLine = "--geheim ***", EndedUtc = Now, ExitCode = 0 },
        ],
        [new MonitoringGap(Now, GapKind.EventsLost, 3, LocalText.Literal("Verlust."))],
        [
            File(Key, Now.AddMinutes(-5), @"C:\100%\a_b.txt"),
            new FileActivity(new ActivityKey(7, Key.CreatedUtc, Now, "", "", "", AttributionQuality.Exact, true), FileCategory.Other, new FileCounters { Reads = 9 }),
        ],
        [
            new RegistryActivity(
                new ActivityKey(7, Key.CreatedUtc, Now.AddMinutes(-4), @"HKLM\Run", "", "x", AttributionQuality.Exact, false),
                RegistryCategory.Autostart, new RegistryCounters { SetValues = 1 }),
        ],
        [
            new NetworkConnection(
                7, Key.CreatedUtc, Now.AddMinutes(-3), NetworkProtocol.Tcp, "::1", 5000, "2001:db8::1", 443, AttributionQuality.Exact,
                ConnectionDirection.Outbound, Now.AddMinutes(-3), Now, null, false, 10, 20, 1, 1, "ziel.example"),
        ],
        [new DnsQuery(7, Key.CreatedUtc, Now.AddMinutes(-3), "ziel.example", 28, 0, AttributionQuality.Exact, "2001:db8::1", 1)],
        alerts: [Alert(RiskLevel.High)]);

    private static FileActivity File(ProcessKey key, DateTime minute, string path) => new(
        new ActivityKey(key.ProcessId, key.CreatedUtc, minute, path, "", "", AttributionQuality.Exact, false),
        FileCategory.Document,
        new FileCounters { Opens = 1, Reads = 2, BytesRead = 1500, Writes = 1, BytesWritten = 20 });

    private static Alert Alert(RiskLevel level) => new(
        Guid.NewGuid(), Now, Now.AddMinutes(-3), Now, level, Confidence.Medium, 75, LocalText.Literal("Titel"), Key, @"C:\a.exe", LocalText.Literal("Grund"), [], [], 1);
}
