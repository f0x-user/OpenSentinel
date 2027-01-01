using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class NetworkStoreTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Connection_and_query_are_stored_completely()
    {
        using var store = Open();
        var connection = new NetworkConnection(
            5, Now.AddHours(-1), Now, NetworkProtocol.Udp, "::1", 50_000, "2606:4700::1", 443, AttributionQuality.Inferred,
            ConnectionDirection.Inbound, Now, Now.AddSeconds(1), Now.AddSeconds(2), true, 1, 2, 3, 4, "a.example");
        var query = new DnsQuery(6, null, Now, "a.example", 28, uint.MaxValue, AttributionQuality.Unknown, "::1;", 3);

        store.Save([], [], connections: [connection], dns: [query]);

        Assert.Equal(connection, Assert.Single(store.ReadConnections()));
        Assert.Equal(query, Assert.Single(store.ReadDnsQueries()));
    }

    [Fact]
    public void Newer_state_replaces_totals_and_keeps_known_name_and_start()
    {
        using var store = Open();
        var first = Connection(1, Now) with { BytesSent = 100, SendCount = 1, HostName = "a.example", StartedUtc = Now };
        var second = first with
        {
            BytesSent = 150,
            SendCount = 2,
            HostName = null,
            StartedUtc = null,
            LastUtc = Now.AddSeconds(20),
            EndedUtc = Now.AddSeconds(20),
        };

        store.Save([], [], connections: [first]);
        store.Save([], [], connections: [second]);
        store.Save([], [], connections: [first with { FirstUtc = Now.AddMinutes(1) }]);

        var rows = store.ReadConnections();
        Assert.Equal(2, rows.Count);
        Assert.Equal(second with { HostName = "a.example", StartedUtc = Now }, rows[0]);
    }

    [Fact]
    public void Queries_with_the_same_key_are_counted()
    {
        using var store = Open();
        var query = Query(1, Now) with { Count = 2 };

        store.Save([], [], dns: [query]);
        store.Save([], [], dns: [query with { Results = "neu", Count = 3 }, query with { Status = 9003 }]);

        var rows = store.ReadDnsQueries();
        Assert.Equal(2, rows.Count);
        Assert.Equal(query with { Results = "neu", Count = 5 }, rows[0]);
    }

    [Fact]
    public void Retention_uses_the_last_traffic_of_connections()
    {
        using var store = Open();
        store.Save(
            [],
            [],
            connections: [Connection(1, Now.AddDays(-8)), Connection(2, Now.AddDays(-30)) with { LastUtc = Now }],
            dns: [Query(1, Now.AddDays(-8)), Query(2, Now)]);

        store.ApplyRetention(Now);

        Assert.Equal(2, Assert.Single(store.ReadConnections()).ProcessId);
        Assert.Equal(2, Assert.Single(store.ReadDnsQueries()).ProcessId);
    }

    [Fact]
    public void Size_limit_removes_the_oldest_connections_and_queries()
    {
        const long limit = 2 * 1024 * 1024;
        using var store = new ProcessStore(_temp.Path, limit, 100_000, TimeProvider.System);
        var process = new ProcessInfo { Key = new ProcessKey(1, Now), EndedUtc = Now.AddMinutes(8) };
        store.Save([process], []);

        for (var batch = 0; batch < 8; batch++)
        {
            var time = Now.AddMinutes(batch);
            store.Save(
                [],
                [],
                connections: [.. Enumerable.Range(0, 1000).Select(i => Connection((batch * 1000) + i, time) with { HostName = new string('x', 100) })],
                dns: [.. Enumerable.Range(0, 1000).Select(i => Query((batch * 1000) + i, time) with { Name = new string('x', 100) })]);

            var size = new DirectoryInfo(_temp.Path).GetFiles()
                .Where(file => !file.Name.EndsWith("-shm", StringComparison.Ordinal))
                .Sum(file => file.Length);
            Assert.True(size <= limit, $"Stapel {batch}: {size} Byte");
        }

        Assert.Single(store.ReadProcesses());
        Assert.Contains(store.ReadConnections(), row => row.LastUtc == Now.AddMinutes(7));
        Assert.DoesNotContain(store.ReadConnections(), row => row.LastUtc == Now);
        Assert.DoesNotContain(store.ReadDnsQueries(), row => row.MinuteUtc == Now);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void Older_schema_is_migrated_and_keeps_its_data(int version)
    {
        if (version == 1)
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
                INSERT INTO processes (pid, created, attribution) VALUES (7, {Now.ToFileTimeUtc()}, 0);
                PRAGMA user_version = 1;
                """);
        }
        else
        {
            // Version 2 ist Version 3 ohne die neuen Tabellen.
            using (var current = Open())
            {
                current.Save(
                    [new ProcessInfo { Key = new ProcessKey(7, Now) }],
                    [],
                    [new FileActivity(Key(7), FileCategory.Document, new FileCounters { Writes = 1 })]);
            }

            Execute(
                "DROP TABLE connections; DROP TABLE dns_queries; DROP TABLE packets; DROP TABLE packet_flows; "
                + "DROP TABLE alerts; DROP TABLE baseline; DROP TABLE settings; DROP TABLE configuration_changes; PRAGMA user_version = 2;");
        }

        using var store = new ProcessStore(_temp.Path, 100 * 1024 * 1024, 100_000, TimeProvider.System);

        Assert.Equal(new ProcessKey(7, Now), Assert.Single(store.ReadProcesses()).Key);
        Assert.Equal(version - 1, store.ReadFileActivity().Count);
        store.Save([], [], connections: [Connection(1, Now)], dns: [Query(1, Now)]);
        Assert.Single(store.ReadConnections());
        Assert.Single(store.ReadDnsQueries());
        Assert.Empty(store.ReadPackets());
        Assert.Empty(store.ReadPacketFlows());
        Assert.Empty(store.ReadAlerts());
        Assert.Empty(store.ReadBaseline());
        Assert.Equal(9L, Execute("PRAGMA user_version"));
    }

    [Fact]
    public void Process_activity_separates_reused_process_ids_and_respects_the_period()
    {
        using var store = Open();
        var from = Now.AddSeconds(30);
        var old = new ProcessKey(5, Now.AddHours(-2));
        var current = new ProcessKey(5, Now.AddHours(-1));
        DnsQuery Dns(ProcessKey key, DateTime minute) => Query(key.ProcessId, minute) with { ProcessCreatedUtc = key.CreatedUtc };
        NetworkConnection Net(ProcessKey key, DateTime first) => Connection(key.ProcessId, first) with { ProcessCreatedUtc = key.CreatedUtc };
        FileActivity File(ProcessKey key, DateTime minute) => new(
            Key(key.ProcessId) with { ProcessCreatedUtc = key.CreatedUtc, MinuteUtc = minute }, FileCategory.Other, new FileCounters { Opens = 1 });
        RegistryActivity Registry(ProcessKey key, DateTime minute) => new(
            Key(key.ProcessId) with { ProcessCreatedUtc = key.CreatedUtc, MinuteUtc = minute }, RegistryCategory.Other, new RegistryCounters { Opens = 1 });
        store.Save(
            [],
            [],
            [File(current, Now), File(old, Now), File(current, Now.AddMinutes(-1)), File(current, Now.AddMinutes(5))],
            [Registry(current, Now), Registry(old, Now), Registry(current, Now.AddMinutes(5))],
            [
                Net(current, Now.AddMinutes(-10)) with { LastUtc = Now.AddSeconds(40) },
                Net(current, Now.AddMinutes(-9)),
                Net(current, Now.AddMinutes(5)),
                Net(old, Now.AddSeconds(40)),
            ],
            [Dns(current, Now), Dns(old, Now), Dns(current, Now.AddMinutes(5))]);

        var activity = store.ReadProcessActivity(current, from, Now.AddMinutes(1));

        Assert.Equal((Now, current.CreatedUtc), (Assert.Single(activity.Files).Key.MinuteUtc, activity.Files[0].Key.ProcessCreatedUtc!.Value));
        Assert.Equal(current.CreatedUtc, Assert.Single(activity.Registry).Key.ProcessCreatedUtc);
        Assert.Equal(Now.AddMinutes(-10), Assert.Single(activity.Connections).FirstUtc);
        Assert.Equal(current.CreatedUtc, Assert.Single(activity.DnsQueries).ProcessCreatedUtc);
    }

    private static ActivityKey Key(int processId) => new(processId, Now, Now, @"C:\a.txt", "", "", AttributionQuality.Exact, false);

    private static NetworkConnection Connection(int processId, DateTime time) => new(
        processId, Now, time, NetworkProtocol.Tcp, "127.0.0.1", 50_000, "127.0.0.1", 443, AttributionQuality.Exact,
        ConnectionDirection.Outbound, null, time, null, false, 0, 0, 0, 0, null);

    private static DnsQuery Query(int processId, DateTime minute) =>
        new(processId, Now, minute, "a.example", 1, 0, AttributionQuality.Exact, "", 1);

    private object? Execute(string sql)
    {
        using var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private ProcessStore Open() => new(_temp.Path, 100 * 1024 * 1024, 7, TimeProvider.System);
}
