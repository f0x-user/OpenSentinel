using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;
using OpenSentinel.Processes;
using OpenSentinel.Service;
using OpenSentinel.Storage;

namespace OpenSentinel.IntegrationTests;

/// <summary>Beschädigte Datenbank und volle Festplatte, ohne ETW und ohne Administratorrechte.</summary>
public sealed class StorageFailureTests : IDisposable
{
    private readonly TestEnvironment _environment = new();
    private readonly CapturedLog _log = new();

    public StorageFailureTests() => Directory.CreateDirectory(_environment.DataDirectory);

    private string Database => Path.Combine(_environment.DataDirectory, ProcessStore.FileName);

    private string Copy => Path.Combine(_environment.DataDirectory, "damaged-" + ProcessStore.FileName);

    public void Dispose() => _environment.Dispose();

    [Fact]
    public void Damaged_database_is_replaced_at_start()
    {
        File.WriteAllBytes(Database, [.. Enumerable.Repeat((byte)7, 8192)]);

        using var store = Opener().Open();

        Assert.Equal(GapKind.DatabaseReplaced, Assert.Single(store.ReadGaps()).Kind);
        Assert.Equal(8192, new FileInfo(Copy).Length);
    }

    [Fact]
    public void Failed_replacement_keeps_the_damaged_copy()
    {
        File.WriteAllBytes(Database, [.. Enumerable.Repeat((byte)7, 8192)]);
        var failures = 2;
        var opener = Opener(_ =>
        {
            if (failures-- > 0)
            {
                throw new IOException("Datenträger voll");
            }
        });

        Assert.Throws<IOException>(() => opener.Open());
        Assert.Throws<IOException>(() => opener.Open());
        using var store = opener.Open();

        Assert.Equal(GapKind.DatabaseReplaced, Assert.Single(store.ReadGaps()).Kind);
        Assert.Equal(8192, new FileInfo(Copy).Length);
    }

    [Fact]
    public async Task Damage_during_operation_loses_neither_pending_data_nor_running_processes()
    {
        var now = DateTime.UtcNow;
        using (var first = _environment.OpenStore())
        {
            first.Save([.. Enumerable.Range(1000, 2000).Select(id => new ProcessInfo { Key = new ProcessKey(id, now), CommandLine = new string('x', 500) })], []);
        }

        var opener = Opener();
        await using var inspector = new FileInspector();
        var recorder = new ProcessRecorder(
            opener.Open(), new DevicePathResolver(), inspector, _log, replaceDamaged: () => opener.Replace());
        try
        {
            recorder.Handle(new ProcessStarted(now, 5, 1, now, 0, null, 1, false, @"C:\a.exe", false), now);
            Assert.True(recorder.Flush());

            // Auffallen kann der Schaden erst an Seiten, die noch nicht im Zwischenspeicher liegen.
            Overwrite();
            var rounds = 0;
            while (!File.Exists(Copy))
            {
                Assert.True(rounds++ < 20, "Die Datenbank wurde nicht ersetzt: " + string.Join(" / ", _log.Entries));
                recorder.AddGap(new MonitoringGap(now, GapKind.EventsLost, 1, Core.Text.LocalText.Literal("offen " + rounds)));
                recorder.Handle(new ProcessStarted(now.AddSeconds(1), 1000 + (rounds * 90), 1, now.AddSeconds(1), 0, null, 1, false, @"C:\b.exe", false), now);
                recorder.Flush();
            }

            var gaps = recorder.Store!.ReadGaps();
            Assert.Contains(gaps, gap => gap.Kind == GapKind.DatabaseReplaced);
            Assert.Contains(gaps, gap => gap.Text == Core.Text.LocalText.Literal("offen " + rounds));
            Assert.Contains(recorder.Store.ReadProcesses(), process => process.Key.ProcessId == 5);
        }
        finally
        {
            recorder.Store?.Dispose();
        }
    }

    [Fact]
    public async Task Discarded_data_leaves_a_gap_once_storage_works_again()
    {
        var now = DateTime.UtcNow;
        using var store = _environment.OpenStore();
        await using var inspector = new FileInspector();
        var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, _log);

        // Ein Trigger lehnt jedes Speichern ab, wie es eine volle Festplatte täte.
        using (var connection = new SqliteConnection($"Data Source={Database};Pooling=False"))
        {
            connection.Open();
            Execute(connection, "CREATE TRIGGER full BEFORE INSERT ON monitoring_gaps BEGIN SELECT RAISE(ABORT, 'voll'); END");
            for (var i = 0; i < 20_001; i++)
            {
                recorder.AddGap(new MonitoringGap(now, GapKind.EventsLost, 1, Core.Text.LocalText.Literal("verworfen")));
            }

            Assert.False(recorder.Flush());
            Execute(connection, "DROP TRIGGER full");
        }

        recorder.AddGap(new MonitoringGap(now, GapKind.EventsLost, 1, Core.Text.LocalText.Literal("danach")));
        Assert.True(recorder.Flush());

        var gaps = store.ReadGaps();
        Assert.Equal(2, gaps.Count);
        Assert.Equal(20_001, gaps.Single(gap => gap.Kind == GapKind.StorageUnavailable).Count);
    }

    private StoreOpener Opener(Action<ProcessStore>? opened = null) =>
        new(() => _environment.DataDirectory, _ => _environment.OpenStore(), opened ?? (_ => { }), _log);

    // Überschreibt alles hinter der ersten Seite, auch im WAL.
    private void Overwrite()
    {
        foreach (var path in new[] { Database, Database + "-wal" })
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            var garbage = Enumerable.Repeat((byte)0xA5, 4096).ToArray();
            for (file.Position = Math.Min(4096, file.Length); file.Position < file.Length;)
            {
                file.Write(garbage, 0, (int)Math.Min(garbage.Length, file.Length - file.Position));
            }
        }
    }

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }
}
