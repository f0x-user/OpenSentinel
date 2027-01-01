using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class DataExportTests : IDisposable
{
    private const string Tool1 = @"C:\Apps\Tool\1.0\tool.exe";
    private const string Tool2 = @"C:\Apps\Tool\2.5.1\TOOL.exe";
    private const string Other = @"C:\Apps\Anderes\geheim.exe";

    private static readonly DateTime Now = Minute(DateTime.UtcNow.AddHours(-2));

    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Everything_is_exported_with_readable_texts_and_without_internal_numbers()
    {
        Fill();

        var zip = Export();

        Assert.Equal(
            [
                "processes.jsonl", "file_activity.jsonl", "registry_activity.jsonl", "connections.jsonl", "dns_queries.jsonl",
                "monitoring_gaps.jsonl", "alerts.jsonl", "configuration_changes.jsonl", "packets.jsonl", "packet_flows.jsonl",
                "alerts.txt", $"archive/{Now:yyyy-MM-dd}-000001.jsonl", "summary.txt", "summary.json",
            ],
            zip.Keys);
        Assert.DoesNotContain(zip.Keys, name => name.Contains("tool", StringComparison.OrdinalIgnoreCase)
            || name.Contains("geheim", StringComparison.OrdinalIgnoreCase) || name.Contains("baseline", StringComparison.Ordinal));
        Assert.DoesNotContain(zip.Values, text => text.Contains("nur-im-lernstand", StringComparison.Ordinal));

        var processes = Rows(zip, "processes.jsonl");
        Assert.Equal(3, processes.Count);
        Assert.All(processes, row => Assert.Equal("processes", row.GetProperty("table").GetString()));
        Assert.All(processes, row => Assert.EndsWith("Z", row.GetProperty("created").GetString(), StringComparison.Ordinal));
        Assert.Equal(Now, processes[0].GetProperty("created").GetDateTime());
        Assert.False(processes[0].TryGetProperty("export_row", out _));

        var file = Assert.Single(Rows(zip, "file_activity.jsonl"), row => row.GetProperty("pid").GetInt32() == 1);
        Assert.False(file.TryGetProperty("id", out _));
        Assert.Equal(Now, file.GetProperty("minute").GetDateTime());

        var gap = Assert.Single(Rows(zip, "monitoring_gaps.jsonl"), row => row.GetProperty("count").GetInt32() == 7);
        Assert.StartsWith("{\"k\":", gap.GetProperty("text").GetString(), StringComparison.Ordinal);
        Assert.Equal(GapText.Render(Texts.German), gap.GetProperty("text_readable").GetString());
        Assert.EndsWith("Z", gap.GetProperty("time").GetString(), StringComparison.Ordinal);

        var alerts = Rows(zip, "alerts.jsonl");
        var alert = Assert.Single(alerts, row => row.GetProperty("program").GetString() == Other);
        Assert.Equal("Titel", alert.GetProperty("title_readable").GetString());
        Assert.Equal(Tool2, alert.GetProperty("details").GetProperty("Steps")[0].GetProperty("Program").GetString());
        Assert.EndsWith("Z", alert.GetProperty("process_created").GetString(), StringComparison.Ordinal);
        Assert.True(alert.TryGetProperty("id", out _));
        Assert.Contains($"Kennung: {alert.GetProperty("id").GetString()}", zip["alerts.txt"], StringComparison.Ordinal);

        Assert.Single(Rows(zip, "packets.jsonl"));
        Assert.Single(Rows(zip, "packet_flows.jsonl"));
        Assert.Single(Rows(zip, "configuration_changes.jsonl"));
        Assert.Single(Rows(zip, $"archive/{Now:yyyy-MM-dd}-000001.jsonl"), row => row.GetProperty("table").GetString() == "connections");

        var summary = Json(zip);
        Assert.Equal("all", summary.GetProperty("selection").GetString());
        Assert.Equal("9.9.9", summary.GetProperty("version").GetString());
        var kinds = summary.GetProperty("kinds").EnumerateArray().ToDictionary(kind => kind.GetProperty("file").GetString()!);
        Assert.Equal((3, 0), Counts(kinds["processes.jsonl"]));
        Assert.Equal((1, 1), Counts(kinds["connections.jsonl"]));
        Assert.Equal((2, 0), Counts(kinds["alerts.jsonl"]));
        Assert.Equal(Now, kinds["processes.jsonl"].GetProperty("from").GetDateTime());
        Assert.Contains("processes.jsonl: 3 aus der Datenbank, 0 aus den Archiven", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("vertrauliche Angaben", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("doppelt vorkommen", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains(GapText.Render(Texts.German), zip["summary.txt"], StringComparison.Ordinal);

        static (int, int) Counts(JsonElement kind) => (kind.GetProperty("database").GetInt32(), kind.GetProperty("archive").GetInt32());
    }

    [Fact]
    public void A_program_includes_all_versions_archived_processes_and_alerts_that_name_it_in_a_step()
    {
        Fill();
        // Ein dritter Prozess des Programms steht nur noch im Archiv; seine Dateien liegen noch in der Datenbank.
        var archived = new ProcessKey(40, Now.AddMinutes(-30));
        var other = new ProcessKey(41, Now.AddMinutes(-30));
        Archive(
            Line("processes", archived, ("image_path", @"C:\Apps\Tool\0.9\tool.exe")),
            Line("processes", other, ("image_path", Other)),
            Line("dns_queries", archived, ("name", "archiv.example")),
            Line("dns_queries", other, ("name", "fremd.example")),
            """{"table":"dns_queries","pid":0,"name":"niemand.example"}""");
        using (var store = Open())
        {
            store.Save([], [], files: [File(archived, @"C:\Daten\vom-archivierten.txt")]);
        }

        var zip = Export(new ProgramSelection(Tool1.ToUpperInvariant().Replace("1.0", "7.7", StringComparison.Ordinal), ProgramPath.Key));

        Assert.Equal([1, 2], Rows(zip, "processes.jsonl").Select(row => row.GetProperty("pid").GetInt32()));
        Assert.Equal(
            [@"C:\Daten\a.txt", @"C:\Daten\vom-archivierten.txt"],
            Rows(zip, "file_activity.jsonl").Select(row => row.GetProperty("path").GetString()));
        Assert.DoesNotContain(zip.Keys, name => name is "packets.jsonl" or "packet_flows.jsonl" or "configuration_changes.jsonl");
        Assert.Equal(2, Rows(zip, "monitoring_gaps.jsonl").Count);
        // Die Warnung eines anderen Programms zählt, weil ein Schritt das Programm nennt; die zweite nicht.
        var alert = Assert.Single(Rows(zip, "alerts.jsonl"));
        Assert.Equal(Other, alert.GetProperty("program").GetString());
        Assert.Single(zip["alerts.txt"].Split("Kennung:"), part => part.Length > 0);
        var lines = string.Concat(zip.Where(entry => entry.Key.StartsWith("archive/", StringComparison.Ordinal)).Select(entry => entry.Value));
        Assert.Contains("archiv.example", lines, StringComparison.Ordinal);
        Assert.Contains(@"0.9\\tool.exe", lines, StringComparison.Ordinal);
        Assert.DoesNotContain("fremd.example", lines, StringComparison.Ordinal);
        Assert.DoesNotContain("niemand.example", lines, StringComparison.Ordinal);
        Assert.Contains("nicht enthalten: 2.", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("nur im Gesamtexport", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("Lücken sind immer vollständig", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Equal("program", Json(zip).GetProperty("selection").GetString());
        // Das Archiv aus Fill enthält nur eine Verbindung eines anderen Programms und fehlt deshalb.
        Assert.Single(zip.Keys, name => name.StartsWith("archive/", StringComparison.Ordinal));
    }

    [Fact]
    public void A_step_naming_only_the_process_also_selects_the_alert_and_too_many_processes_are_noted()
    {
        var tool = new ProcessKey(1, Now);
        var second = new ProcessKey(2, Now);
        using (var store = Open())
        {
            store.Save(
                [new ProcessInfo { Key = tool, ImagePath = Tool1 }, new ProcessInfo { Key = second, ImagePath = Tool2 }], [],
                alerts: [Alert(Other, Step(@"C:\x\umbenannt.exe", tool))]);
        }

        var zip = Export(new ProgramSelection(Tool1, ProgramPath.Key), maxKeys: 1);

        Assert.Single(Rows(zip, "alerts.jsonl"));
        Assert.Single(Rows(zip, "processes.jsonl"));
        Assert.Contains("mehr als 1 Prozesse", zip["summary.txt"], StringComparison.Ordinal);
        Assert.True(Json(zip).GetProperty("processesTruncated").GetBoolean());
    }

    [Fact]
    public void Damaged_locked_and_oversized_archives_are_noted_and_the_rest_is_kept()
    {
        var day = DateOnly.FromDateTime(Now);
        Archive(Line("dns_queries", new(1, Now), ("name", "eins.example")));
        Archive(Line("dns_queries", new(1, Now), ("name", "zwei.example")));
        var first = Assert.Single(EventArchive.Files(_temp.Path));
        var complete = first.Bytes;
        Archive(Line("dns_queries", new(1, Now), ("name", new Random(1).GetString("abcdefghij", 500))));
        using (var stream = System.IO.File.OpenWrite(first.Path))
        {
            stream.SetLength(complete + 40);
        }

        new EventArchive(_temp.Path, 1 << 20).Append(
            day,
            Encoding.UTF8.GetBytes(
                "kein json\n"
                + "{\"table\":\"fremd\"}\n"
                + "{\"table\":\"dns_queries\",\"name\":\"" + new string('x', 1100 * 1024) + "\"}\n"
                + Line("dns_queries", new(1, Now), ("name", "drei.example")) + "\n"));
        new EventArchive(_temp.Path, 1 << 20).Append(day, "{\"table\":\"dns_queries\"}\n"u8);
        var locked = EventArchive.Files(_temp.Path)[2];
        using var block = new FileStream(locked.Path, FileMode.Open, FileAccess.Read, FileShare.None);

        var zip = Export();

        var name = $"{Now:yyyy-MM-dd}";
        Assert.Equal(
            ["eins.example", "zwei.example"],
            Rows(zip, $"archive/{name}-000001.jsonl").Select(row => row.GetProperty("name").GetString()));
        Assert.Equal("drei.example", Assert.Single(Rows(zip, $"archive/{name}-000002.jsonl")).GetProperty("name").GetString());
        var summary = Json(zip);
        Assert.Equal(3, summary.GetProperty("invalidArchiveLines").GetInt32());
        Assert.Equal(
            [($"archive-{name}-000001.jsonl.gz", "incomplete"), ($"archive-{name}-000003.jsonl.gz", "unreadable")],
            summary.GetProperty("archiveProblems").EnumerateArray()
                .Select(problem => (problem.GetProperty("name").GetString()!, problem.GetProperty("problem").GetString()!)));
        Assert.Contains("unvollständig oder beschädigt", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("nicht lesbar", zip["summary.txt"], StringComparison.Ordinal);
    }

    [Fact]
    public void An_archive_deleted_during_the_export_is_noted()
    {
        var random = new Random(2);
        Archive([.. Enumerable.Range(0, 3000).Select(i => Line("dns_queries", new(1, Now), ("name", random.GetString("abcdefghij", 200))))]);
        new EventArchive(_temp.Path, 1 << 20).Append(DateOnly.FromDateTime(Now), "{\"table\":\"dns_queries\"}\n"u8);
        var second = EventArchive.Files(_temp.Path)[1].Path;

        // Erst die Zeilen des ersten Archivs sind so groß; dann ist die Liste der Archive schon gelesen.
        var zip = Export(onWrite: position =>
        {
            if (position > 100_000)
            {
                System.IO.File.Delete(second);
            }
        });

        var problem = Assert.Single(Json(zip).GetProperty("archiveProblems").EnumerateArray());
        Assert.Equal("missing", problem.GetProperty("problem").GetString());
        Assert.Contains("inzwischen gelöscht", zip["summary.txt"], StringComparison.Ordinal);
    }

    [Fact]
    public void The_service_keeps_writing_and_can_shrink_its_log_during_the_export()
    {
        using var store = Open();
        var random = new Random(3);
        var keys = Enumerable.Range(1, 5000).Select(i => new ProcessKey(i, Now)).ToArray();
        store.Save([.. keys.Select(key => new ProcessInfo { Key = key, CommandLine = random.GetString("abcdefghij", 100) })], []);
        var written = 0;

        var zip = Export(onWrite: _ =>
        {
            if (written < 20)
            {
                written++;
                store.Save([new ProcessInfo { Key = new ProcessKey(100_000 + written, Now) }], []);
                using var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
                connection.Open();
                using var checkpoint = connection.CreateCommand();
                checkpoint.CommandText = "PRAGMA wal_checkpoint(TRUNCATE)";
                // 0: Keine Verbindung hält das Schreibprotokoll fest.
                Assert.Equal(0L, checkpoint.ExecuteScalar());
            }
        });

        Assert.True(written > 1, "Während des Exports wurde nicht geschrieben.");
        Assert.Equal(keys.Select(key => key.ProcessId), Rows(zip, "processes.jsonl").Select(row => row.GetProperty("pid").GetInt32()));
    }

    [Fact]
    public void Older_schemas_without_tables_or_columns_are_exported()
    {
        Sql(
            $"""
            CREATE TABLE processes (pid INTEGER NOT NULL, created INTEGER NOT NULL, attribution INTEGER NOT NULL, image_path TEXT,
                PRIMARY KEY (pid, created));
            CREATE TABLE monitoring_gaps (id INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind INTEGER NOT NULL,
                count INTEGER NOT NULL, text TEXT NOT NULL, end_time INTEGER);
            CREATE TABLE alerts (id TEXT PRIMARY KEY, created INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
                level INTEGER NOT NULL, confidence INTEGER NOT NULL, score INTEGER NOT NULL, title TEXT NOT NULL,
                pid INTEGER NOT NULL, process_created INTEGER NOT NULL, program TEXT NOT NULL, reason TEXT NOT NULL,
                occurrences INTEGER NOT NULL, details TEXT NOT NULL);
            INSERT INTO processes VALUES (1, {Now.ToFileTimeUtc()}, 0, '{Tool1}');
            INSERT INTO monitoring_gaps VALUES (1, {Now.ToFileTimeUtc()}, 0, 1, 'Alter Satz', NULL);
            INSERT INTO alerts VALUES ('{Guid.Empty}', {Now.ToFileTimeUtc()}, {Now.ToFileTimeUtc()}, {Now.ToFileTimeUtc()}, 2, 1, 5,
                'Alter Titel', 1, {Now.ToFileTimeUtc()}, '{Tool1}', 'Alter Grund', 1, '{"{"}"Steps":[],"Caveats":[]{"}"}');
            PRAGMA user_version = 4;
            """);

        var zip = Export(new ProgramSelection(Tool2, ProgramPath.Key));

        Assert.Single(Rows(zip, "processes.jsonl"));
        Assert.Empty(Rows(zip, "file_activity.jsonl"));
        Assert.Empty(Rows(zip, "connections.jsonl"));
        Assert.Equal("Alter Satz", Assert.Single(Rows(zip, "monitoring_gaps.jsonl")).GetProperty("text_readable").GetString());
        Assert.Equal(JsonValueKind.Array, Assert.Single(Rows(zip, "alerts.jsonl")).GetProperty("details").GetProperty("Steps").ValueKind);
        Assert.Contains("Alter Titel", zip["alerts.txt"], StringComparison.Ordinal);
    }

    [Fact]
    public void A_newer_schema_is_refused_and_a_missing_database_still_exports_the_archives()
    {
        Assert.False(DataExport.HasData(_temp.File("fehlt")));
        Assert.False(DataExport.HasData(_temp.Path));
        Archive(Line("dns_queries", new(1, Now), ("name", "nur-archiv.example")));
        Assert.True(DataExport.HasData(_temp.Path));
        Assert.Contains(Export().Values, text => text.Contains("nur-archiv.example", StringComparison.Ordinal));
        Assert.Single(Directory.GetFiles(_temp.Path));

        Sql("PRAGMA user_version = 1000");
        var exception = Assert.Throws<StorageException>(() => Export());
        Assert.Contains("neueren Version", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Summary_alerts_and_readable_texts_follow_the_language()
    {
        Fill();
        var english = Texts.Culture("en")!;

        var zip = Export(culture: english);

        Assert.Contains("Selection: all data", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("confidential", zip["summary.txt"], StringComparison.Ordinal);
        Assert.Contains("ID: ", zip["alerts.txt"], StringComparison.Ordinal);
        Assert.Contains(
            Rows(zip, "monitoring_gaps.jsonl"), row => row.GetProperty("text_readable").GetString() == GapText.Render(english));
    }

    [Fact]
    public void A_cancelled_export_stops()
    {
        Fill();
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(
            () => DataExport.Write(new MemoryStream(), Request(Texts.German, null), cancel.Token));
    }

    private static readonly LocalText GapText = LocalText.Of("gap.alertsDeleted");

    private static DateTime Minute(DateTime time) => new(time.Ticks - (time.Ticks % TimeSpan.TicksPerMinute), DateTimeKind.Utc);

    private static FileActivity File(ProcessKey key, string path) => new(
        new ActivityKey(key.ProcessId, key.CreatedUtc, Now, path, "", "", AttributionQuality.Exact, false),
        FileCategory.Document,
        new FileCounters { Reads = 1 });

    private static AlertStep Step(string program, ProcessKey? process) => new(
        Now, StatementKind.Observation, null, 1, process, program, LocalText.Literal("Schritt"), [], 0, null, null,
        AttributionQuality.Exact);

    private static Alert Alert(string program, params AlertStep[] steps) => new(
        Guid.NewGuid(), Now, Now, Now, RiskLevel.Medium, Confidence.Medium, 10, LocalText.Literal("Titel"),
        new ProcessKey(999, Now), program, LocalText.Literal("Grund"), steps, [], 1);

    private static string Line(string table, ProcessKey key, params (string Name, string Value)[] values)
    {
        var row = new Dictionary<string, object>
        {
            ["table"] = table,
            ["pid"] = key.ProcessId,
            ["created"] = key.CreatedUtc,
            ["minute"] = Now,
        };
        foreach (var (name, value) in values)
        {
            row[name] = value;
        }

        return JsonSerializer.Serialize(row);
    }

    private static List<JsonElement> Rows(Dictionary<string, string> zip, string name) =>
        [.. zip[name].Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonDocument.Parse(line).RootElement)];

    private static JsonElement Json(Dictionary<string, string> zip) => JsonDocument.Parse(zip["summary.json"]).RootElement;

    private void Archive(params string[] lines) => Appender().Append(
        DateOnly.FromDateTime(Now), Encoding.UTF8.GetBytes(string.Concat(lines.Select(line => line + "\n"))));

    private EventArchive? _appender;

    private EventArchive Appender() => _appender ??= new EventArchive(_temp.Path, 64 << 20);

    private ProcessStore Open() => new(_temp.Path, 1L << 30, 30, TimeProvider.System);

    private void Fill()
    {
        var first = new ProcessKey(1, Now);
        var second = new ProcessKey(2, Now);
        var other = new ProcessKey(3, Now);
        using var store = Open();
        store.Save(
            [
                new ProcessInfo { Key = first, ImagePath = Tool1 },
                new ProcessInfo { Key = second, ImagePath = Tool2 },
                new ProcessInfo { Key = other, ImagePath = Other },
            ],
            [new MonitoringGap(Now, GapKind.StateEvicted, 7, GapText), new MonitoringGap(Now, GapKind.EventsLost, 1, GapText)],
            files: [File(first, @"C:\Daten\a.txt"), File(other, @"C:\Daten\b.txt")],
            connections:
            [
                new NetworkConnection(
                    3, Now, Now, NetworkProtocol.Tcp, "10.0.0.2", 50000, "203.0.113.1", 443, AttributionQuality.Exact,
                    ConnectionDirection.Outbound, Now, Now, null, false, 1, 2, 1, 1, null),
            ],
            packets: [new PacketRecord(Now, ConnectionDirection.Outbound, 6, "10.0.0.2", 50000, "203.0.113.1", 443, 60, TcpControl.Syn, "SYN")],
            packetFlows: [new PacketFlow(Now, 6, "10.0.0.2", 50000, "203.0.113.1", 443, 1, 0, 60, 0, 1, 0, 0, null, null, null)],
            alerts: [Alert(Other, Step(Tool2, null)), Alert(@"C:\Apps\Dritte\x.exe", Step(Other, other))],
            baseline: [new BaselineEntry(BaselineKind.KnownProgram, "nur-im-lernstand", "x", Now, Now)]);
        store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "1" }, Now);
        store.RecordConfiguration(new Dictionary<string, string> { ["a"] = "2" }, Now);
        Archive("""{"table":"connections","pid":3,"first":"2026-01-01T00:00:00Z","last":"2026-01-01T00:01:00Z"}""");
    }

    private void Sql(string sql)
    {
        using var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private ExportRequest Request(System.Globalization.CultureInfo culture, ProgramSelection? program, int? maxKeys = null)
    {
        var request = new ExportRequest(_temp.Path, culture, "9.9.9", Now, alert => AlertText.Format(alert, culture))
        {
            Program = program,
        };
        return maxKeys is { } max ? request with { MaxProgramKeys = max } : request;
    }

    private Dictionary<string, string> Export(
        ProgramSelection? program = null, System.Globalization.CultureInfo? culture = null, int? maxKeys = null,
        Action<long>? onWrite = null)
    {
        var buffer = new MemoryStream();
        using (var output = new HookStream(buffer, onWrite))
        {
            DataExport.Write(output, Request(culture ?? Texts.German, program, maxKeys), TestContext.Current.CancellationToken);
        }

        buffer.Position = 0;
        using var zip = new ZipArchive(buffer, ZipArchiveMode.Read);
        return zip.Entries.ToDictionary(
            entry => entry.FullName,
            entry =>
            {
                using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                return reader.ReadToEnd();
            });
    }

}

/// <summary>Meldet jedes Schreiben, um währenddessen etwas zu tun oder zu messen.</summary>
internal sealed class HookStream(Stream inner, Action<long>? onWrite) : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => true;

    public override bool CanWrite => true;

    public override long Length => inner.Length;

    public override long Position
    {
        get => inner.Position;
        set => inner.Position = value;
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        inner.Write(buffer);
        onWrite?.Invoke(inner.Position);
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Flush() => inner.Flush();

    public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);

    public override void SetLength(long value) => inner.SetLength(value);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>Allein ausgeführt, damit andere Tests die Messung nicht verfälschen.</summary>
[CollectionDefinition(nameof(DataExportMemoryTests), DisableParallelization = true)]
public sealed class DataExportMemoryGroup;

[Collection(nameof(DataExportMemoryTests))]
public sealed class DataExportMemoryTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void A_large_archive_is_never_held_in_memory()
    {
        // 48 MiB entpackt in einer Datei, doppelt so viel wie die erlaubte Zunahme.
        var random = new Random(4);
        var block = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Range(0, 4096).Select(_ =>
            "{\"table\":\"dns_queries\",\"pid\":1,\"name\":\"" + random.GetString("ab", 980) + "\"}\n")));
        var archive = new EventArchive(_temp.Path, 1L << 30);
        const int Blocks = 12;
        for (var i = 0; i < Blocks; i++)
        {
            archive.Append(new DateOnly(2026, 5, 1), block);
        }

        var before = GC.GetTotalMemory(forceFullCollection: true);
        var peak = 0L;
        var writes = 0;
        using var file = File.Create(_temp.File("gross.zip"));
        using (var output = new HookStream(file, _ =>
        {
            if (writes++ % 100 == 0)
            {
                peak = Math.Max(peak, GC.GetTotalMemory(forceFullCollection: true) - before);
            }
        }))
        {
            DataExport.Write(
                output, new ExportRequest(_temp.Path, Texts.German, "1", DateTime.UtcNow, _ => ""),
                TestContext.Current.CancellationToken);
        }

        Assert.True(writes > 100, $"Nur {writes} Schreibzugriffe.");
        Assert.InRange(peak, 0, 24L << 20);
        file.Position = 0;
        using var zip = new ZipArchive(file, ZipArchiveMode.Read);
        Assert.Equal((long)Blocks * block.Length, zip.GetEntry("archive/2026-05-01-000001.jsonl")!.Length);
    }
}
