using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class ProcessStoreTests : IDisposable
{
    private static readonly DateTime Now = DateTime.UtcNow;
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Upsert_keeps_known_values_and_follows_the_latest_end()
    {
        using var store = Open();
        var parent = new ProcessKey(1, Now.AddHours(-1));
        var full = new ProcessInfo
        {
            Key = new ProcessKey(2, Now),
            SequenceNumber = ulong.MaxValue,
            ParentKey = parent,
            ParentProcessId = 1,
            ParentAttribution = AttributionQuality.Exact,
            SessionId = 3,
            IsElevated = true,
            ImagePath = @"C:\a.exe",
            CommandLine = "a 'x'; DROP TABLE processes",
            Inspection = new FileInspection("00", SignatureStatus.Valid, "Test", null, ImageConfirmed: true),
        };
        store.Save([full], []);
        store.Save([new ProcessInfo { Key = full.Key, EndedUtc = Now.AddSeconds(1), ExitCode = -5 }], []);

        Assert.Equal(full with { EndedUtc = Now.AddSeconds(1), ExitCode = -5 }, Assert.Single(store.ReadProcesses()));
    }

    [Fact]
    public void Gaps_are_stored()
    {
        using var store = Open();
        var gap = new MonitoringGap(Now, GapKind.SessionEnded, 1, LocalText.Literal("Text"), Now.AddSeconds(2), GapSource.Registry);

        store.Save([], [gap]);

        Assert.Equal(gap, Assert.Single(store.ReadGaps()));
    }

    [Fact]
    public void Size_limit_is_enforced_and_running_processes_are_kept()
    {
        const long limit = 2 * 1024 * 1024;
        using var store = Open(limit);
        var running = Process(1, ended: null);
        store.Save([running], []);

        for (var batch = 0; batch < 8; batch++)
        {
            store.Save([.. Enumerable.Range(0, 200).Select(i => Process(1000 + (batch * 200) + i, Now.AddSeconds(batch)))], []);

            var size = new DirectoryInfo(_temp.Path).GetFiles()
                .Where(file => !file.Name.EndsWith("-shm", StringComparison.Ordinal))
                .Sum(file => file.Length);
            Assert.True(size <= limit, $"Stapel {batch}: {size} Byte");
        }

        var kept = store.ReadProcesses();
        Assert.Contains(kept, process => process.Key == running.Key);
        Assert.Contains(kept, process => process.EndedUtc == Now.AddSeconds(7));
        Assert.DoesNotContain(kept, process => process.EndedUtc == Now);
    }

    [Fact]
    public void Retention_removes_old_ended_processes_and_gaps_only()
    {
        using var store = Open();
        store.Save(
            [Process(1, Now.AddDays(-8)), Process(2, Now.AddDays(-6)), Process(3, null) with { Key = new ProcessKey(3, Now.AddDays(-30)) }],
            [new MonitoringGap(Now.AddDays(-8), GapKind.EventsLost, 1, LocalText.Literal("alt")), new MonitoringGap(Now, GapKind.EventsLost, 1, LocalText.Literal("neu"))]);

        store.ApplyRetention(Now);

        Assert.Equal([3, 2], store.ReadProcesses().Select(process => process.Key.ProcessId));
        Assert.Equal("neu", Assert.Single(store.ReadGaps()).Text.De());
    }

    [Fact]
    public void Gap_is_kept_as_long_as_its_period_reaches_into_the_retention()
    {
        using var store = Open();
        store.Save(
            [],
            [
                new MonitoringGap(Now.AddDays(-30), GapKind.DataArchived, 1, LocalText.Literal("reicht hinein"), Now.AddDays(-1)),
                new MonitoringGap(Now.AddDays(-30), GapKind.DataArchived, 1, LocalText.Literal("vorbei"), Now.AddDays(-8)),
            ]);

        store.ApplyRetention(Now);

        Assert.Equal("reicht hinein", Assert.Single(store.ReadGaps()).Text.De());
    }

    [Fact]
    public void Open_records_not_confirmed_are_closed()
    {
        using (var first = Open())
        {
            first.Save([Process(1, null), Process(2, null)], []);
        }

        using var store = Open();

        Assert.Equal(1, store.CloseOpenExcept([new ProcessKey(1, Now)], Now.AddMinutes(1)));
        var processes = store.ReadProcesses();
        Assert.Null(processes.Single(process => process.Key.ProcessId == 1).EndedUtc);
        var closed = processes.Single(process => process.Key.ProcessId == 2);
        Assert.Equal(Now.AddMinutes(1), closed.EndedUtc);
        Assert.Null(closed.ExitCode);
    }

    [Fact]
    public void Newer_schema_is_rejected_without_changing_the_file()
    {
        using (var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version = 99";
            command.ExecuteNonQuery();
        }

        var before = File.ReadAllBytes(_temp.File(ProcessStore.FileName));

        var exception = Assert.Throws<StorageException>(() => Open());

        Assert.Contains("neueren Version", exception.Message, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllBytes(_temp.File(ProcessStore.FileName)));
    }

    [Fact]
    public void Damaged_database_is_reported_and_kept()
    {
        var content = Enumerable.Repeat((byte)7, 8192).ToArray();
        File.WriteAllBytes(_temp.File(ProcessStore.FileName), content);

        var exception = Assert.Throws<StorageException>(() => Open());

        Assert.True(ProcessStore.IsDamage(exception));
        Assert.Equal(content, File.ReadAllBytes(_temp.File(ProcessStore.FileName)));
    }

    [Fact]
    public void Damaged_database_is_set_aside_and_deleted_after_the_retention_time()
    {
        var content = Enumerable.Repeat((byte)7, 8192).ToArray();
        File.WriteAllBytes(_temp.File(ProcessStore.FileName), content);
        File.WriteAllBytes(_temp.File(ProcessStore.FileName + "-wal"), content);

        ProcessStore.SetAside(_temp.Path);

        var copy = _temp.File("damaged-" + ProcessStore.FileName);
        Assert.Equal(content, File.ReadAllBytes(copy));
        Assert.Equal(content, File.ReadAllBytes(copy + "-wal"));
        using (var store = Open())
        {
            store.Save([], []);
            Assert.True(File.Exists(copy));
        }

        File.SetLastWriteTimeUtc(copy, DateTime.UtcNow.AddDays(-8));
        using (var store = Open())
        {
            store.Save([], []);
        }

        Assert.Empty(Directory.GetFiles(_temp.Path, "damaged-*"));
    }

    [Fact]
    public void Damaged_database_stays_while_someone_reads_it()
    {
        Open().Dispose();
        using var reader = new FileStream(_temp.File(ProcessStore.FileName), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

        Assert.Throws<StorageException>(() => ProcessStore.SetAside(_temp.Path));

        Assert.True(File.Exists(_temp.File(ProcessStore.FileName)));
    }

    [Fact]
    public void Folder_belongs_to_one_store_at_a_time()
    {
        using (Open())
        {
            var exception = Assert.Throws<StorageException>(() => Open());
            Assert.False(ProcessStore.IsDamage(exception));
        }

        Open().Dispose();
        Assert.False(File.Exists(_temp.File("opensentinel.lock")));
    }

    private ProcessStore Open(long maxBytes = 100 * 1024 * 1024) => new(_temp.Path, maxBytes, 7, TimeProvider.System);

    private static ProcessInfo Process(int processId, DateTime? ended) => new()
    {
        Key = new ProcessKey(processId, Now),
        CommandLine = new string('x', 2000),
        EndedUtc = ended,
    };
}
