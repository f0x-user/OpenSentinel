using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class StorageLimitTests : IDisposable
{
    private const long MiB = 1024 * 1024;
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly TempDirectory _temp = new();
    private readonly FixedTime _time = new(Now);

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Every_row_is_either_in_the_database_or_exactly_once_in_the_archive()
    {
        const int batches = 10;
        const int perBatch = 500;
        using var store = Open(4 * MiB);

        for (var batch = 0; batch < batches; batch++)
        {
            SaveRows(store, batch * perBatch, perBatch, Now.AddMinutes(batch), Readable);
        }

        var lines = ArchiveLines();
        Assert.NotEmpty(lines);
        Assert.DoesNotContain(store.ReadGaps(), gap => gap.Kind == GapKind.DataDeleted);
        var all = Enumerable.Range(0, batches * perBatch).ToList();

        // Vereinigung aus Datenbank und Archiv: jede Zeile genau einmal.
        Assert.Equal(all.Select(i => Readable(i)), store.ReadFileActivity().Select(row => row.Key.Path)
            .Concat(Archived(lines, "file_activity", "path")).OrderBy(Number));
        Assert.Equal(all.Select(i => "HKLM\\" + Readable(i)), store.ReadRegistryActivity().Select(row => row.Key.Path)
            .Concat(Archived(lines, "registry_activity", "path")).OrderBy(Number));
        Assert.Equal(all.Select(i => Readable(i)), store.ReadConnections().Select(row => row.HostName!)
            .Concat(Archived(lines, "connections", "host_name")).OrderBy(Number));
        Assert.Equal(all.Select(i => Readable(i)), store.ReadDnsQueries().Select(row => row.Name)
            .Concat(Archived(lines, "dns_queries", "name")).OrderBy(Number));
        Assert.Equal(all.Select(i => i + 1), store.ReadProcesses().Select(process => process.Key.ProcessId)
            .Concat(lines.Where(line => Table(line) == "processes").Select(line => line.GetProperty("pid").GetInt32())).Order());

        var file = lines.First(line => Table(line) == "file_activity");
        var minute = file.GetProperty("minute").GetString()!;
        Assert.EndsWith("Z", minute, StringComparison.Ordinal);
        var parsed = file.GetProperty("minute").GetDateTime();
        Assert.Equal(Now.AddMinutes(Number(file.GetProperty("path").GetString()!) / perBatch), parsed);
        Assert.Equal(DateTimeKind.Utc, parsed.Kind);
        Assert.Contains(@"C:\Büro\Jürgen\", file.GetProperty("path").GetString(), StringComparison.Ordinal);
        Assert.False(file.TryGetProperty("id", out _));

        var archived = store.ReadGaps().Where(gap => gap.Kind == GapKind.DataArchived).ToList();
        Assert.Equal(lines.Count, archived.Sum(gap => gap.Count));
        foreach (var (source, tables) in new (GapSource, string[])[]
        {
            (GapSource.File, ["file_activity"]),
            (GapSource.Registry, ["registry_activity"]),
            (GapSource.Network, ["connections", "dns_queries"]),
            (GapSource.Process, ["processes"]),
        })
        {
            Assert.Equal(
                lines.Count(line => tables.Contains(Table(line))),
                archived.Where(gap => gap.Source == source).Sum(gap => gap.Count));
        }
    }

    [Fact]
    public void Size_limit_holds_under_continuous_load_and_keeps_open_severe_alerts()
    {
        const long limit = 4 * MiB;
        const int batches = 30;
        const int perBatch = 250;
        var random = new Random(7);
        using var store = Open(limit, retentionDays: 100);
        var running = Enumerable.Range(1, 3)
            .Select(i => new ProcessInfo { Key = new ProcessKey(900_000 + i, Now.AddDays(-1)), CommandLine = "läuft" })
            .ToArray();
        var severe = Enumerable.Range(0, 20)
            .Select(i => Alert(i % 2 == 0 ? RiskLevel.High : RiskLevel.Critical, Now.AddSeconds(i), "p" + (i % 4), "Zeitleiste " + i))
            .ToArray();
        store.Save(running, [], alerts: severe);

        for (var batch = 0; batch < batches; batch++)
        {
            _time.Now = Now.AddHours(6 * batch);
            var texts = Enumerable.Range(0, perBatch).Select(_ => random.GetString(Alphabet, 150)).ToArray();
            SaveRows(store, batch * perBatch, perBatch, _time.Now, i => texts[i % perBatch] + "-" + i);

            var total = FolderBytes();
            Assert.True(total <= limit, $"Stapel {batch}: {total} Byte");
            Assert.Null(store.MaintenanceError);
        }

        var oldest = ArchiveFiles()[0];
        Assert.True(oldest.Day > DateOnly.FromDateTime(Now), $"Älteste Archivdatei: {oldest.Day}");
        Assert.Contains(store.ReadGaps(), gap => gap.Kind == GapKind.DataDeleted && gap.Text.De().Contains("Archivdateien", StringComparison.Ordinal));
        var alerts = store.ReadAlerts();
        Assert.Equal(severe.Select(alert => alert.Id).Order(), alerts.Select(alert => alert.Id).Order());
        Assert.All(alerts, alert => Assert.Single(alert.Steps));
        Assert.Equal(3, store.ReadProcesses().Count(process => process.EndedUtc is null));
    }

    [Fact]
    public void Size_limit_holds_when_each_save_brings_more_than_the_reserve()
    {
        const long limit = 15 * MiB;
        using var store = Open(limit);
        for (var round = 0; round < 5; round++)
        {
            SaveRows(store, round * 10_000, 10_000, Now, Readable);
            if (FolderBytes() > limit)
            {
                // Das Verdrängen hat ein Zeitbudget, das auf einem langsamen Datenträger nicht immer reicht. Dann muss
                // es der nächste Speichervorgang aufholen; dauerhaftes Wachsen fällt weiter auf.
                store.Save([], []);
            }

            Assert.True(FolderBytes() <= limit, $"Runde {round}: {FolderBytes()} Byte");
        }
    }

    [Fact]
    public void Archive_share_is_at_most_a_quarter_after_every_save()
    {
        const long limit = 2 * MiB;
        var random = new Random(11);
        using var store = Open(limit);

        for (var batch = 0; batch < 20; batch++)
        {
            var texts = Enumerable.Range(0, 250).Select(_ => random.GetString(Alphabet, 150)).ToArray();
            SaveRows(store, batch * 250, 250, Now, i => texts[i % 250] + "-" + i);

            var archives = ArchiveFiles().Sum(file => file.Bytes);
            Assert.True(archives <= limit / 4, $"Stapel {batch}: Archive {archives} Byte, erlaubt {limit / 4}");
        }
    }

    [Fact]
    public void Open_read_transaction_does_not_block_saving_or_cost_archives()
    {
        const long limit = 4 * MiB;
        using var store = Open(limit);
        var next = 0;
        while (ArchiveFiles().Count == 0)
        {
            SaveRows(store, next, 500, Now, Readable);
            next += 500;
        }

        using (var reader = Connect())
        {
            using var transaction = reader.BeginTransaction(deferred: true);
            using var select = reader.CreateCommand();
            select.Transaction = transaction;
            select.CommandText = "SELECT COUNT(*) FROM file_activity";
            select.ExecuteScalar();
            for (var batch = 0; batch < 5; batch++)
            {
                var watch = Stopwatch.StartNew();
                SaveRows(store, next, 500, Now, Readable);
                next += 500;
                Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"Speichern dauerte {watch.Elapsed}");
                Assert.Null(store.MaintenanceError);
            }

            Assert.DoesNotContain(store.ReadGaps(), gap => gap.Kind == GapKind.DataDeleted);
            Assert.Equal(next, store.ReadFileActivity().Count + ArchiveLines().Count(line => Table(line) == "file_activity"));
        }

        SaveRows(store, next, 10, Now, Readable);

        Assert.True(FolderBytes() <= limit, $"{FolderBytes()} Byte");
    }

    [Fact]
    public void Schema_5_is_migrated_without_loss_and_old_details_stay_readable()
    {
        var alert = Alert(RiskLevel.High, Now, @"C:\Büro\a.exe", "Text „ü“");
        var process = new ProcessInfo { Key = new ProcessKey(7, Now), CommandLine = "a b", EndedUtc = Now };
        var gap = new MonitoringGap(Now, GapKind.EventsLost, 3, LocalText.Literal("Lücke"), Now.AddSeconds(1), GapSource.File);
        using (var current = Open(100 * MiB))
        {
            SaveRows(current, 0, 5, Now, Readable);
            current.Save([process], [gap], alerts: [alert]);
            current.RecordConfiguration(new Dictionary<string, string> { ["a"] = "1" }, Now);
            current.RecordConfiguration(new Dictionary<string, string> { ["a"] = "2" }, Now);
            current.Acknowledge(alert.Id, RiskLevel.High, Now);
        }

        var before = Snapshot();
        DowngradeDetails();
        Assert.Equal("text", Scalar("SELECT typeof(details) FROM alerts"));

        // Vor der Umstellung: Die lesenden Zugriffe verstehen das JSON als Text.
        Assert.Equivalent(alert, Assert.Single(AlertReader.Read(_temp.Path)), strict: true);
        using (var history = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30)))
        {
            Assert.Equivalent(alert, history.ReadAlert(alert.Id)!.Alert, strict: true);
        }

        Assert.Equal(5L, Scalar("PRAGMA user_version"));

        using (var store = Open(100 * MiB))
        {
            Assert.Equivalent(alert, Assert.Single(store.ReadAlerts()), strict: true);
        }

        Assert.Equal(9L, Scalar("PRAGMA user_version"));
        Assert.Equal("blob", Scalar("SELECT typeof(details) FROM alerts"));
        Assert.Equal(before, Snapshot());
        Assert.Equivalent(alert, Assert.Single(AlertReader.Read(_temp.Path)), strict: true);
        using var reader = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));
        var details = reader.ReadAlert(alert.Id)!;
        Assert.Equivalent(alert, details.Alert, strict: true);
        Assert.Equal(Now, details.AcknowledgedUtc);
    }

    [Fact]
    public void Archives_are_removed_once_their_whole_day_is_expired_and_foreign_files_stay()
    {
        using var store = Open(4 * MiB, retentionDays: 7);
        var today = DateOnly.FromDateTime(Now);
        var archive = new EventArchive(_temp.Path, MiB);
        archive.Append(today.AddDays(-8), "{}\n"u8);
        archive.Append(today.AddDays(-7), "{}\n"u8);
        string[] foreign = ["archive-notiz.jsonl.gz", "andere.txt", "archive-2020-01-01-x.jsonl.gz"];
        foreach (var name in foreign)
        {
            File.WriteAllBytes(_temp.File(name), new byte[5 * MiB]);
        }

        store.ApplyRetention(Now);

        Assert.Equal([today.AddDays(-7)], ArchiveFiles().Select(file => file.Day));
        store.ApplyRetention(Now.Date.AddDays(1).AddTicks(-1));
        Assert.Single(ArchiveFiles());
        store.ApplyRetention(Now.Date.AddDays(1));
        Assert.Empty(ArchiveFiles());
        Assert.Empty(store.ReadGaps());

        // Große fremde Dateien zählen nicht: Nichts wird verdrängt.
        SaveRows(store, 0, 100, Now, Readable);
        Assert.Equal(100, store.ReadFileActivity().Count);
        Assert.Empty(store.ReadGaps());
        Assert.All(foreign, name => Assert.Equal(5 * MiB, new FileInfo(_temp.File(name)).Length));
    }

    [Fact]
    public void Unwritable_archive_does_not_stop_the_limit()
    {
        const long limit = 2 * MiB;
        // Ein Ordner an der Stelle der Archivdatei: Anhängen scheitert.
        Directory.CreateDirectory(_temp.File("archive-2026-05-01-000001.jsonl.gz"));
        using var store = Open(limit);

        for (var batch = 0; batch < 8; batch++)
        {
            SaveRows(store, batch * 500, 500, Now, Readable);
            Assert.True(FolderBytes() <= limit, $"Stapel {batch}: {FolderBytes()} Byte");
        }

        Assert.Null(store.MaintenanceError);
        Assert.Empty(ArchiveFiles());
        Assert.Contains(
            store.ReadGaps(),
            gap => gap.Kind == GapKind.DataDeleted && gap.Text.De().Contains("nicht beschreibbar", StringComparison.Ordinal));
        Assert.DoesNotContain(store.ReadGaps(), gap => gap.Kind == GapKind.DataArchived);
    }

    [Fact]
    public void Locked_oldest_archive_does_not_stop_the_limit()
    {
        const long limit = 2 * MiB;
        // Größer als der Archivanteil und von einem anderen Programm ohne Löschfreigabe geöffnet.
        var path = _temp.File("archive-2026-04-30-000001.jsonl.gz");
        File.WriteAllBytes(path, new byte[600 * 1024]);
        using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var store = Open(limit);

        for (var batch = 0; batch < 8; batch++)
        {
            SaveRows(store, batch * 500, 500, Now, Readable);
        }

        Assert.True(FolderBytes() <= limit, $"{FolderBytes()} Byte, Bereinigung: {store.MaintenanceError}");
    }

    [Fact]
    public void Archive_files_of_the_store_rotate_and_are_not_continued_after_reopening()
    {
        const long limit = 2 * MiB;
        using (var store = Open(limit, maxArchiveFileBytes: 8 * 1024))
        {
            for (var batch = 0; batch < 12; batch++)
            {
                SaveRows(store, batch * 500, 500, Now, Readable);
            }
        }

        var before = ArchiveFiles();
        Assert.True(before.Count > 1, $"{before.Count} Dateien");
        // Höchstens ein Block je Datei, wenn er allein schon größer als die Grenze ist.
        Assert.All(before, file => Assert.True(file.Bytes <= 8 * 1024 || Sections(file.Path) == 1, $"{file.Path}: {file.Bytes} Byte"));

        using (var reopened = Open(limit, maxArchiveFileBytes: 8 * 1024))
        {
            for (var batch = 12; batch < 16; batch++)
            {
                SaveRows(reopened, batch * 500, 500, Now, Readable);
            }
        }

        var after = ArchiveFiles();
        Assert.True(after.Count > before.Count);
        Assert.Equal(before, after.Take(before.Count));
        Assert.NotEmpty(ArchiveLines());
    }

    [Fact]
    public void Acknowledged_alerts_go_first_and_a_flood_displaces_itself()
    {
        using var store = Open(100 * MiB, retentionDays: 30);
        var singles = Enumerable.Range(0, 3)
            .Select(i => Alert(RiskLevel.High, Now.AddDays(-20).AddSeconds(i), "einzeln" + i))
            .ToArray();
        var seen = Enumerable.Range(0, 5).Select(i => Alert(RiskLevel.Critical, Now.AddHours(1).AddSeconds(i), "gesehen")).ToArray();
        var flood = Enumerable.Range(0, ProcessStore.MaxHighAlerts - 8 + 105)
            .Select(i => Alert(RiskLevel.High, Now.AddMilliseconds(i), "flut"))
            .ToArray();
        var first = ProcessStore.MaxHighAlerts - 8;
        store.Save([], [], alerts: [.. singles, .. seen, .. flood.Take(first)]);
        Assert.All(seen, alert => Assert.Equal(AcknowledgeResult.Acknowledged, store.Acknowledge(alert.Id, RiskLevel.Critical, Now)));

        store.Save([], [], alerts: flood[first..(first + 5)]);

        var kept = store.ReadAlerts().Select(alert => alert.Id).ToHashSet();
        Assert.Equal(ProcessStore.MaxHighAlerts, kept.Count);
        Assert.DoesNotContain(seen, alert => kept.Contains(alert.Id));
        Assert.All(flood.Take(first + 5), alert => Assert.Contains(alert.Id, kept));

        store.Save([], [], alerts: flood[(first + 5)..]);

        kept = [.. store.ReadAlerts().Select(alert => alert.Id)];
        Assert.Equal(ProcessStore.MaxHighAlerts, kept.Count);
        Assert.All(singles, alert => Assert.Contains(alert.Id, kept));
        Assert.DoesNotContain(flood.Take(100), alert => kept.Contains(alert.Id));
        Assert.All(flood.Skip(100), alert => Assert.Contains(alert.Id, kept));
    }

    [Fact]
    public void Above_the_byte_share_open_alerts_lose_only_their_timeline()
    {
        using var store = Open(20 * MiB, retentionDays: 30);
        var random = new Random(3);
        var single = Alert(RiskLevel.High, Now.AddDays(-20), "einzeln");
        var flood = Enumerable.Range(0, 200)
            .Select(i =>
            {
                var alert = Alert(RiskLevel.High, Now.AddSeconds(i), "flut");
                var steps = Enumerable.Range(0, 30)
                    .Select(_ => alert.Steps[0] with { Text = LocalText.Literal(random.GetString(Alphabet, 1000)), Target = random.GetString(Alphabet, 800) });
                return alert with { Steps = [.. steps] };
            })
            .ToArray();

        store.Save([], [], alerts: [single, .. flood]);

        var kept = store.ReadAlerts().ToDictionary(alert => alert.Id);
        Assert.Equal(flood.Length + 1, kept.Count);
        Assert.Single(kept[single.Id].Steps);
        Assert.Equal(30, kept[flood[^1].Id].Steps.Count);
        Assert.Empty(kept[flood[0].Id].Steps);
        Assert.Contains("Zeitleiste wurde entfernt", Assert.Single(kept[flood[0].Id].Caveats).De(), StringComparison.Ordinal);
        var gap = Assert.Single(store.ReadGaps(), gap => gap.Kind == GapKind.StateEvicted);
        Assert.Contains("Zeitleisten", gap.Text.De(), StringComparison.Ordinal);
        Assert.Equal(kept.Values.Count(alert => alert.Steps.Count == 0), gap.Count);
    }

    [Fact]
    public void Losses_are_collected_for_an_hour_and_then_start_a_new_note()
    {
        using var store = new ProcessStore(_temp.Path, 100 * MiB, 7, _time, maxPacketRows: 10);
        var port = 0;
        void Save(int count) => store.Save(
            [],
            [],
            packets:
            [
                .. Enumerable.Range(0, count).Select(_ => new PacketRecord(
                    _time.Now, ConnectionDirection.Outbound, 6, "10.0.0.1", ++port, "10.0.0.9", 443, 60, TcpControl.Ack, "")),
            ]);

        Save(15);
        _time.Now = Now.AddMinutes(59);
        Save(3);

        var note = Assert.Single(store.ReadGaps());
        Assert.Equal((GapKind.DataDeleted, GapSource.Packets, 8L), (note.Kind, note.Source, note.Count));
        Assert.Equal(Now, note.TimeUtc);

        _time.Now = Now.AddMinutes(61);
        Save(4);

        Assert.Equal([8L, 4L], store.ReadGaps().Select(gap => gap.Count));
    }

    [Fact]
    public void Archive_holds_the_stored_command_line_and_the_summary_counts_all_own_files()
    {
        const string commandLine = "programm.exe --token *** \"Ä b\" <x>";
        var old = Now.AddDays(-2);
        using var store = Open(2 * MiB);
        store.Save([new ProcessInfo { Key = new ProcessKey(5, old), CommandLine = commandLine, EndedUtc = old }], []);
        for (var batch = 0; ArchiveLines().Count == 0; batch++)
        {
            SaveRows(store, batch * 500, 500, Now, Readable);
        }

        var line = Assert.Single(ArchiveLines(), line => Table(line) == "processes" && line.GetProperty("pid").GetInt32() == 5);
        Assert.Equal(commandLine, line.GetProperty("command_line").GetString());
        File.WriteAllBytes(_temp.File("andere.txt"), new byte[1000]);

        using var history = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));
        var bytes = history.ReadSummary(Now).Bytes;

        Assert.True(File.Exists(_temp.File(ProcessStore.FileName + "-shm")));
        Assert.Equal(FolderBytes() - 1000, bytes);
    }

    private ProcessStore Open(long maxBytes, int retentionDays = 7, long maxArchiveFileBytes = 50 * MiB) =>
        new(_temp.Path, maxBytes, retentionDays, _time, maxArchiveFileBytes: maxArchiveFileBytes);

    // Je Nummer eine Datei-, Registry-, Verbindungs-, DNS-Zeile und ein beendeter Prozess.
    private static void SaveRows(ProcessStore store, int start, int count, DateTime time, Func<int, string> text)
    {
        var numbers = Enumerable.Range(start, count).ToArray();
        var created = Now.AddDays(-1);
        ActivityKey Key(string path) => new(1, created, time, path, "", "", AttributionQuality.Exact, false);
        store.Save(
            [.. numbers.Select(i => new ProcessInfo { Key = new ProcessKey(i + 1, created), ImagePath = text(i), EndedUtc = time })],
            [],
            [.. numbers.Select(i => new FileActivity(Key(text(i)), FileCategory.Document, new FileCounters { Writes = 1 }))],
            [.. numbers.Select(i => new RegistryActivity(Key("HKLM\\" + text(i)), RegistryCategory.Other, new RegistryCounters { SetValues = 1 }))],
            [
                .. numbers.Select(i => new NetworkConnection(
                    1, created, time, NetworkProtocol.Tcp, "10.0.0.1", i, "10.0.0.9", 443, AttributionQuality.Exact,
                    ConnectionDirection.Outbound, time, time, time, false, 1, 1, 1, 1, text(i))),
            ],
            [.. numbers.Select(i => new DnsQuery(1, created, time, text(i), 1, 0, AttributionQuality.Exact, "", 1))]);
    }

    private static string Readable(int number) => $@"C:\Büro\Jürgen\Datei-{number}";

    private static int Number(string text) => int.Parse(text[(text.LastIndexOf('-') + 1)..], System.Globalization.CultureInfo.InvariantCulture);

    private static Alert Alert(RiskLevel level, DateTime last, string program, string text = "Schritt")
    {
        var process = new ProcessKey(5, Now.AddMinutes(-3));
        var step = new AlertStep(
            Now, StatementKind.Observation, null, 0, process, program, LocalText.Literal(text), [], 0, null, null, AttributionQuality.Exact);
        return new Alert(
            Guid.NewGuid(), Now, Now, last, level, Confidence.Medium, 75, LocalText.Literal("Titel"), process, program,
            LocalText.Literal("Grund"), [step], [LocalText.Literal("Einschränkung")], 1);
    }

    private long FolderBytes() => Directory.GetFiles(_temp.Path).Sum(path => new FileInfo(path).Length);

    private IReadOnlyList<ArchiveFile> ArchiveFiles() => EventArchive.Files(_temp.Path);

    private List<JsonElement> ArchiveLines()
    {
        var result = new List<JsonElement>();
        foreach (var file in ArchiveFiles())
        {
            using var reader = new StreamReader(new GZipStream(File.OpenRead(file.Path), CompressionMode.Decompress));
            while (reader.ReadLine() is { } line)
            {
                using var document = JsonDocument.Parse(line);
                result.Add(document.RootElement.Clone());
            }
        }

        return result;
    }

    // Zählt die gzip-Abschnitte an ihrem Kopf.
    private static int Sections(string path) => File.ReadAllBytes(path).AsSpan().Count((ReadOnlySpan<byte>)[0x1F, 0x8B, 0x08, 0x00]);

    private static string Table(JsonElement line) => line.GetProperty("table").GetString()!;

    private static IEnumerable<string> Archived(List<JsonElement> lines, string table, string property) =>
        lines.Where(line => Table(line) == table).Select(line => line.GetProperty(property).GetString()!);

    private SqliteConnection Connect()
    {
        var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        return connection;
    }

    private object? Scalar(string sql)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    // Stellt den Stand von Schema 5 her: die Einzelheiten als JSON-Text.
    private void DowngradeDetails()
    {
        using var connection = Connect();
        using var select = connection.CreateCommand();
        select.CommandText = "SELECT details FROM alerts";
        using var buffer = new MemoryStream((byte[])select.ExecuteScalar()!);
        using var json = new StreamReader(new GZipStream(buffer, CompressionMode.Decompress));
        using var update = connection.CreateCommand();
        update.CommandText = "UPDATE alerts SET details = $details; PRAGMA user_version = 5";
        update.Parameters.AddWithValue("$details", json.ReadToEnd());
        update.ExecuteNonQuery();
    }

    // Alle Zeilen aller Tabellen; bei den Warnungen ohne die umgestellte Spalte.
    private List<string> Snapshot()
    {
        using var connection = Connect();
        var result = new List<string>();
        foreach (var table in new[]
        {
            "processes", "monitoring_gaps", "file_activity", "registry_activity", "connections", "dns_queries", "alerts",
            "settings", "configuration_changes",
        })
        {
            using var command = connection.CreateCommand();
            command.CommandText = $"SELECT * FROM {table}";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var values = Enumerable.Range(0, reader.FieldCount)
                    .Where(i => reader.GetName(i) != "details")
                    .Select(i => Convert.ToString(reader.GetValue(i), System.Globalization.CultureInfo.InvariantCulture));
                result.Add(table + "|" + string.Join('|', values));
            }
        }

        return result;
    }

    private sealed class FixedTime(DateTime now) : TimeProvider
    {
        public DateTime Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
