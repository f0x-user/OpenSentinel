using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class ActivityStoreTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Rows_with_the_same_key_are_added_up_ignoring_case()
    {
        using var store = Open();
        var file = new FileActivity(Key(@"C:\a.txt"), FileCategory.Document, new FileCounters { Writes = 1, BytesWritten = 10 });
        var registry = new RegistryActivity(
            Key(@"HKLM\a") with { ValueName = "Wert" }, RegistryCategory.Other, new RegistryCounters { SetValues = 2 });

        store.Save([], [], [file], [registry]);
        store.Save(
            [],
            [],
            [file with { Key = file.Key with { Path = @"c:\A.TXT" }, Category = FileCategory.KnowledgeBase }],
            [registry]);

        Assert.Equal(
            file with { Category = FileCategory.KnowledgeBase, Counters = new FileCounters { Writes = 2, BytesWritten = 20 } },
            Assert.Single(store.ReadFileActivity()));
        Assert.Equal(registry with { Counters = new RegistryCounters { SetValues = 4 } }, Assert.Single(store.ReadRegistryActivity()));
    }

    [Fact]
    public void After_reopening_a_known_key_gets_a_second_row_and_no_count_is_lost()
    {
        var file = new FileActivity(Key(@"C:\a.txt") with { MinuteUtc = DateTime.UtcNow }, FileCategory.Document, new FileCounters { Writes = 1 });
        using (var store = Open())
        {
            store.Save([], [], [file]);
        }

        using var reopened = Open();
        reopened.Save([], [], [file]);
        reopened.Save([], [], [file]);

        Assert.Equal([1L, 2L], reopened.ReadFileActivity().Select(row => row.Counters.Writes).Order());
    }

    [Fact]
    public void Rolled_back_save_leaves_no_trace_for_the_next_one()
    {
        var file = new FileActivity(Key(@"C:\a.txt"), FileCategory.Document, new FileCounters { Writes = 1 });
        using var store = Open();

        Assert.ThrowsAny<Exception>(() => store.Save([], [], [file, null!]));
        store.Save([], [], [file]);

        Assert.Equal(file, Assert.Single(store.ReadFileActivity()));
    }

    [Fact]
    public void All_counters_and_key_parts_are_stored()
    {
        using var store = Open();
        var file = new FileActivity(
            new ActivityKey(5, Now.AddHours(-1), Now, @"C:\alt", @"C:\neu", "", AttributionQuality.Inferred, false),
            FileCategory.Credential,
            new FileCounters
            {
                Opens = 1,
                Reads = 2,
                BytesRead = 3,
                Writes = 4,
                BytesWritten = 5,
                Creates = 6,
                Overwrites = 7,
                AttributeChanges = 8,
                Deletes = 9,
                Renames = 10,
                Denied = 11,
                Failed = 12,
                NotFound = 13,
            });
        var registry = new RegistryActivity(
            new ActivityKey(6, null, Now, "", "", "", AttributionQuality.Unknown, true),
            RegistryCategory.Service,
            new RegistryCounters
            {
                Opens = 1,
                Creates = 2,
                Deletes = 3,
                SetValues = 4,
                DeleteValues = 5,
                ReadValues = 6,
                Denied = 7,
                Failed = 8,
                NotFound = 9,
            });

        store.Save([], [], [file], [registry]);

        Assert.Equal(file, Assert.Single(store.ReadFileActivity()));
        Assert.Equal(registry, Assert.Single(store.ReadRegistryActivity()));
    }

    [Fact]
    public void Retention_removes_old_activities()
    {
        using var store = Open();
        store.Save(
            [],
            [],
            [File(1, Now.AddDays(-8)), File(2, Now)],
            [Registry(1, Now.AddDays(-8)), Registry(2, Now)]);

        store.ApplyRetention(Now);

        Assert.Equal(2, Assert.Single(store.ReadFileActivity()).Key.ProcessId);
        Assert.Equal(2, Assert.Single(store.ReadRegistryActivity()).Key.ProcessId);
    }

    [Fact]
    public void Size_limit_removes_old_activities_before_newer_processes_and_gaps()
    {
        const long limit = 2 * 1024 * 1024;
        using var store = new ProcessStore(_temp.Path, limit, 100_000, TimeProvider.System);
        var process = new ProcessInfo { Key = new ProcessKey(1, Now), EndedUtc = Now.AddMinutes(8) };
        store.Save([process], [new MonitoringGap(Now, GapKind.EventsLost, 1, OpenSentinel.Core.Text.LocalText.Literal("Text"))]);

        for (var batch = 0; batch < 8; batch++)
        {
            var minute = Now.AddMinutes(batch);
            store.Save(
                [],
                [],
                [.. Enumerable.Range(0, 1000).Select(i => File((batch * 1000) + i, minute))],
                [.. Enumerable.Range(0, 1000).Select(i => Registry((batch * 1000) + i, minute))]);

            var size = new DirectoryInfo(_temp.Path).GetFiles()
                .Where(file => !file.Name.EndsWith("-shm", StringComparison.Ordinal))
                .Sum(file => file.Length);
            Assert.True(size <= limit, $"Stapel {batch}: {size} Byte");
        }

        Assert.Single(store.ReadProcesses());
        var gaps = store.ReadGaps();
        Assert.Single(gaps, gap => gap.Kind == GapKind.EventsLost);
        Assert.Equal([GapSource.File, GapSource.Registry], gaps.Where(gap => gap.Kind == GapKind.DataArchived).Select(gap => gap.Source).Order());
        var files = store.ReadFileActivity();
        Assert.Contains(files, file => file.Key.MinuteUtc == Now.AddMinutes(7));
        Assert.DoesNotContain(files, file => file.Key.MinuteUtc == Now);
        Assert.DoesNotContain(store.ReadRegistryActivity(), row => row.Key.MinuteUtc == Now);
    }

    [Fact]
    public void Schema_1_is_migrated_and_keeps_its_data()
    {
        // Das Schema der Version 1, wie es Phase 2 angelegt hat.
        Execute(
            $"""
            CREATE TABLE processes (pid INTEGER NOT NULL, created INTEGER NOT NULL, sequence INTEGER, parent_pid INTEGER,
                parent_created INTEGER, parent_key_pid INTEGER, attribution INTEGER NOT NULL, session_id INTEGER,
                is_elevated INTEGER, image_path TEXT, command_line TEXT, ended INTEGER, exit_code INTEGER, sha256 TEXT,
                signature_status INTEGER, signer TEXT, inspection_note TEXT, PRIMARY KEY (pid, created));
            CREATE INDEX processes_ended ON processes (ended);
            CREATE TABLE monitoring_gaps (id INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind INTEGER NOT NULL,
                count INTEGER NOT NULL, text TEXT NOT NULL, end_time INTEGER);
            INSERT INTO processes (pid, created, attribution, sha256, signature_status)
                VALUES (7, {Now.ToFileTimeUtc()}, 0, 'ab', 1);
            INSERT INTO monitoring_gaps (time, kind, count, text) VALUES ({Now.ToFileTimeUtc()}, 1, 3, 'alt');
            PRAGMA user_version = 1;
            """);

        using var store = new ProcessStore(_temp.Path, 100 * 1024 * 1024, 100_000, TimeProvider.System);

        var process = Assert.Single(store.ReadProcesses());
        Assert.Equal(new ProcessKey(7, Now), process.Key);
        Assert.Equal(new FileInspection("ab", SignatureStatus.Valid, null, null), process.Inspection);
        Assert.Equal(new MonitoringGap(Now, GapKind.EventsLost, 3, OpenSentinel.Core.Text.LocalText.Literal("alt")), Assert.Single(store.ReadGaps()));
        store.Save([], [], [File(1, Now)], [Registry(1, Now)]);
        Assert.Single(store.ReadFileActivity());
        Assert.Single(store.ReadRegistryActivity());
    }

    [Fact]
    public void Failed_migration_leaves_the_old_schema()
    {
        // Die vorhandene Spalte lässt die Umstellung nach ihrem Beginn scheitern.
        Execute(
            """
            CREATE TABLE processes (pid INTEGER, created INTEGER, ended INTEGER);
            CREATE TABLE monitoring_gaps (id INTEGER PRIMARY KEY, time INTEGER, source INTEGER);
            PRAGMA user_version = 1;
            """);

        Assert.Throws<StorageException>(() => Open());

        Assert.Equal(1L, Execute("PRAGMA user_version"));
        Assert.Equal(0L, Execute("SELECT COUNT(*) FROM pragma_table_info('processes') WHERE name = 'image_confirmed'"));
    }

    private object? Execute(string sql)
    {
        using var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private ProcessStore Open() => new(_temp.Path, 100 * 1024 * 1024, 7, TimeProvider.System);

    private static ActivityKey Key(string path) => new(1, Now, Now, path, "", "", AttributionQuality.Exact, false);

    private static FileActivity File(int processId, DateTime minute) => new(
        Key(@"C:\Ordner\" + new string('x', 100)) with { ProcessId = processId, MinuteUtc = minute },
        FileCategory.Other,
        new FileCounters { Opens = 1 });

    private static RegistryActivity Registry(int processId, DateTime minute) => new(
        Key(@"HKLM\" + new string('x', 100)) with { ProcessId = processId, MinuteUtc = minute },
        RegistryCategory.Other,
        new RegistryCounters { Opens = 1 });
}
