using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

// Verbindungen und DNS ab Schema 3. Eine Verbindung wird durch ihren neuen Stand ersetzt, DNS wird gezählt.
public sealed partial class ProcessStore
{
    private const string ConnectionKeyColumns =
        "pid, created, first, protocol, local_address, local_port, remote_address, remote_port";

    private const string ConnectionColumns = ConnectionKeyColumns
        + ", attribution, direction, started, last, ended, failed, bytes_sent, bytes_received, send_count, receive_count, host_name";

    private const string DnsKeyColumns = "pid, created, minute, name, type, status";
    private const string DnsColumns = DnsKeyColumns + ", attribution, results, count";

    private SqliteCommand? _connectionUpsert;
    private SqliteCommand? _dnsUpsert;

    public IReadOnlyList<NetworkConnection> ReadConnections() => ReadConnections("");

    public IReadOnlyList<DnsQuery> ReadDnsQueries() => ReadDnsQueries("");

    /// <summary>
    /// Dateien, Registry, Verbindungen und DNS genau dieses Prozesses im Zeitraum. Verbindungen zählen, wenn
    /// sie ihn berühren; alles andere ist je Minute gespeichert, die angebrochene erste Minute zählt mit.
    /// </summary>
    public ProcessActivity ReadProcessActivity(ProcessKey key, DateTime fromUtc, DateTime toUtc)
    {
        (string, object?)[] parameters =
        [
            ("$pid", key.ProcessId),
            ("$created", key.CreatedUtc.ToFileTimeUtc()),
            ("$from", fromUtc.ToFileTimeUtc()),
            ("$minute", fromUtc.ToFileTimeUtc() - (fromUtc.ToFileTimeUtc() % TimeSpan.TicksPerMinute)),
            ("$to", toUtc.ToFileTimeUtc()),
        ];
        const string Process = "WHERE pid = $pid AND created = $created AND ";
        const string Minutes = Process + "minute >= $minute AND minute <= $to";
        return new ProcessActivity(
            ReadFileActivity(Minutes, parameters),
            ReadRegistryActivity(Minutes, parameters),
            ReadConnections(Process + "last >= $from AND first <= $to", parameters),
            ReadDnsQueries(Minutes, parameters));
    }

    private static string NetworkTable(string table, string columns, string key, string time) =>
        $"""
        CREATE TABLE {table} (
            id INTEGER PRIMARY KEY,
            {columns},
            UNIQUE ({key})
        );
        CREATE INDEX {table}_{time} ON {table} ({time});
        """;

    private void MigrateToSchema3(SqliteTransaction transaction)
    {
        var connections = NetworkTable(
            "connections",
            """
            pid INTEGER NOT NULL, created INTEGER NOT NULL, first INTEGER NOT NULL, protocol INTEGER NOT NULL,
            local_address TEXT NOT NULL, local_port INTEGER NOT NULL, remote_address TEXT NOT NULL,
            remote_port INTEGER NOT NULL, attribution INTEGER NOT NULL, direction INTEGER NOT NULL, started INTEGER,
            last INTEGER NOT NULL, ended INTEGER, failed INTEGER NOT NULL, bytes_sent INTEGER NOT NULL,
            bytes_received INTEGER NOT NULL, send_count INTEGER NOT NULL, receive_count INTEGER NOT NULL, host_name TEXT
            """,
            ConnectionKeyColumns,
            "last");
        var dns = NetworkTable(
            "dns_queries",
            """
            pid INTEGER NOT NULL, created INTEGER NOT NULL, minute INTEGER NOT NULL, name TEXT NOT NULL,
            type INTEGER NOT NULL, status INTEGER NOT NULL, attribution INTEGER NOT NULL, results TEXT NOT NULL,
            count INTEGER NOT NULL
            """,
            DnsKeyColumns,
            "minute");
        using var command = Command($"{connections}\n{dns}\nPRAGMA user_version = 3;", transaction);
        command.ExecuteNonQuery();
    }

    private void SaveNetwork(
        IReadOnlyCollection<NetworkConnection> connections, IReadOnlyCollection<DnsQuery> dns, SqliteTransaction transaction)
    {
        if (connections.Count > 0)
        {
            _connectionUpsert ??= NetworkUpsert(
                "connections",
                ConnectionColumns,
                ConnectionKeyColumns,
                """
                attribution = excluded.attribution,
                direction = excluded.direction,
                started = COALESCE(excluded.started, started),
                last = excluded.last,
                ended = excluded.ended,
                failed = excluded.failed,
                bytes_sent = excluded.bytes_sent,
                bytes_received = excluded.bytes_received,
                send_count = excluded.send_count,
                receive_count = excluded.receive_count,
                host_name = COALESCE(excluded.host_name, host_name)
                """);
            _connectionUpsert.Transaction = transaction;
            foreach (var c in connections)
            {
                Run(_connectionUpsert,
                    c.ProcessId, c.ProcessCreatedUtc?.ToFileTimeUtc() ?? 0, c.FirstUtc.ToFileTimeUtc(), (int)c.Protocol,
                    c.LocalAddress, c.LocalPort, c.RemoteAddress, c.RemotePort, (int)c.Attribution, (int)c.Direction,
                    c.StartedUtc?.ToFileTimeUtc(), c.LastUtc.ToFileTimeUtc(), c.EndedUtc?.ToFileTimeUtc(), c.Failed,
                    c.BytesSent, c.BytesReceived, c.SendCount, c.ReceiveCount, c.HostName);
            }
        }

        if (dns.Count > 0)
        {
            _dnsUpsert ??= NetworkUpsert(
                "dns_queries",
                DnsColumns,
                DnsKeyColumns,
                "attribution = MIN(attribution, excluded.attribution), results = excluded.results, count = count + excluded.count");
            _dnsUpsert.Transaction = transaction;
            foreach (var q in dns)
            {
                Run(_dnsUpsert,
                    q.ProcessId, q.ProcessCreatedUtc?.ToFileTimeUtc() ?? 0, q.MinuteUtc.ToFileTimeUtc(), q.Name,
                    (long)q.Type, (long)q.Status, (int)q.Attribution, q.Results, q.Count);
            }
        }

        static void Run(SqliteCommand command, params ReadOnlySpan<object?> values)
        {
            for (var i = 0; i < values.Length; i++)
            {
                command.Parameters[i].Value = values[i] ?? DBNull.Value;
            }

            command.ExecuteNonQuery();
        }
    }

    private SqliteCommand NetworkUpsert(string table, string columns, string key, string update)
    {
        var names = columns.Split(", ");
        var command = _connection.CreateCommand();
        command.CommandText =
            $"""
            INSERT INTO {table} ({columns}) VALUES ({string.Join(", ", names.Select(column => "$" + column))})
            ON CONFLICT ({key}) DO UPDATE SET
                {update}
            """;
        foreach (var column in names)
        {
            command.Parameters.Add(new SqliteParameter { ParameterName = "$" + column });
        }

        return command;
    }

    private List<NetworkConnection> ReadConnections(string filter, params (string Name, object? Value)[] parameters)
    {
        using var command = Command($"SELECT {ConnectionColumns} FROM connections {filter} ORDER BY first, id", null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<NetworkConnection>();
        while (reader.Read())
        {
            result.Add(new NetworkConnection(
                reader.GetInt32(0),
                Time(reader.GetInt64(1)),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                (NetworkProtocol)reader.GetInt32(3),
                reader.GetString(4),
                reader.GetInt32(5),
                reader.GetString(6),
                reader.GetInt32(7),
                (AttributionQuality)reader.GetInt32(8),
                (ConnectionDirection)reader.GetInt32(9),
                reader.IsDBNull(10) ? null : DateTime.FromFileTimeUtc(reader.GetInt64(10)),
                DateTime.FromFileTimeUtc(reader.GetInt64(11)),
                reader.IsDBNull(12) ? null : DateTime.FromFileTimeUtc(reader.GetInt64(12)),
                reader.GetBoolean(13),
                reader.GetInt64(14),
                reader.GetInt64(15),
                reader.GetInt64(16),
                reader.GetInt64(17),
                Text(reader, 18)));
        }

        return result;
    }

    private List<DnsQuery> ReadDnsQueries(string filter, params (string Name, object? Value)[] parameters)
    {
        using var command = Command($"SELECT {DnsColumns} FROM dns_queries {filter} ORDER BY minute, id", null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<DnsQuery>();
        while (reader.Read())
        {
            result.Add(new DnsQuery(
                reader.GetInt32(0),
                Time(reader.GetInt64(1)),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                reader.GetString(3),
                (uint)reader.GetInt64(4),
                (uint)reader.GetInt64(5),
                (AttributionQuality)reader.GetInt32(6),
                reader.GetString(7),
                reader.GetInt64(8)));
        }

        return result;
    }

    // 0 steht für „kein Prozess bekannt“.
    private static DateTime? Time(long created) => created == 0 ? null : DateTime.FromFileTimeUtc(created);
}
