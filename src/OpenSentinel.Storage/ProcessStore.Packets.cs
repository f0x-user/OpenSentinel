using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

// Paketmitschnitt ab Schema 3: eigene Aufbewahrung und Zeilengrenze. Flüsse mit gleichem Schlüssel werden addiert.
public sealed partial class ProcessStore
{
    private const int MaxPacketRows = 500_000;
    private const int PacketDeleteBatch = 1000;
    // Die Aufbewahrung ist in Stunden angegeben, darum häufiger als bei den übrigen Daten.
    private static readonly TimeSpan PacketRetentionInterval = TimeSpan.FromMinutes(1);

    private const string PacketColumns =
        "time, direction, protocol, local_address, local_port, remote_address, remote_port, length, flags, info";

    private const string FlowKeyColumns = "protocol, local_address, local_port, remote_address, remote_port, minute";

    private const string FlowColumns = FlowKeyColumns
        + ", packets_sent, packets_received, bytes_sent, bytes_received, syn, fin, rst, server_name, alpn, tls_version";

    private SqliteCommand? _packetInsert;
    private SqliteCommand? _flowUpsert;
    private DateTime _nextPacketRetention;

    public IReadOnlyList<PacketRecord> ReadPackets() => ReadPackets("");

    public IReadOnlyList<PacketFlow> ReadPacketFlows() => ReadPacketFlows("");

    /// <summary>
    /// Pakete im Zeitraum, die zu einer Verbindung dieses Prozesses passen: gleiches Protokoll, gleiche
    /// Endpunkte, höchstens eine Minute vor oder nach der Verbindung. Pakete tragen keine PID, die Zuordnung
    /// ist deshalb immer abgeleitet.
    /// </summary>
    public IReadOnlyList<Attributed<PacketRecord>> ReadPackets(ProcessKey key, DateTime fromUtc, DateTime toUtc) =>
    [
        .. ReadPackets(
            $"""
            WHERE id IN (
                SELECT p.id FROM connections c JOIN packets p
                    ON {SameEndpoints} AND p.time >= c.first - $slack AND p.time <= c.last + $slack
                WHERE c.pid = $pid AND c.created = $created AND p.time >= $from AND p.time <= $to)
            """,
            Parameters(key, fromUtc.ToFileTimeUtc(), toUtc))
            .Select(packet => new Attributed<PacketRecord>(packet, AttributionQuality.Inferred)),
    ];

    /// <summary>Wie <see cref="ReadPackets(ProcessKey, DateTime, DateTime)"/> für die Flüsse je Minute.</summary>
    public IReadOnlyList<Attributed<PacketFlow>> ReadPacketFlows(ProcessKey key, DateTime fromUtc, DateTime toUtc)
    {
        var from = fromUtc.ToFileTimeUtc();
        return
        [
            .. ReadPacketFlows(
                $"""
                WHERE id IN (
                    SELECT p.id FROM connections c JOIN packet_flows p
                        ON {SameEndpoints} AND p.minute + {TimeSpan.TicksPerMinute} > c.first - $slack AND p.minute <= c.last + $slack
                    WHERE c.pid = $pid AND c.created = $created AND p.minute >= $from AND p.minute <= $to)
                """,
                Parameters(key, from - (from % TimeSpan.TicksPerMinute), toUtc))
                .Select(flow => new Attributed<PacketFlow>(flow, AttributionQuality.Inferred)),
        ];
    }

    private const string SameEndpoints =
        "p.protocol = c.protocol AND p.local_address = c.local_address AND p.local_port = c.local_port"
        + " AND p.remote_address = c.remote_address AND p.remote_port = c.remote_port";

    private static (string, object?)[] Parameters(ProcessKey key, long from, DateTime toUtc) =>
    [
        ("$pid", key.ProcessId),
        ("$created", key.CreatedUtc.ToFileTimeUtc()),
        ("$from", from),
        ("$to", toUtc.ToFileTimeUtc()),
        ("$slack", TimeSpan.TicksPerMinute),
    ];

    private static string PacketTables() =>
        $"""
        CREATE TABLE packets (
            id INTEGER PRIMARY KEY,
            time INTEGER NOT NULL, direction INTEGER NOT NULL, protocol INTEGER NOT NULL, local_address TEXT NOT NULL,
            local_port INTEGER NOT NULL, remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL,
            length INTEGER NOT NULL, flags INTEGER NOT NULL, info TEXT NOT NULL
        );
        CREATE INDEX packets_time ON packets (time);
        CREATE INDEX packets_endpoints ON packets (protocol, local_address, local_port, remote_address, remote_port, time);
        CREATE TABLE packet_flows (
            id INTEGER PRIMARY KEY,
            protocol INTEGER NOT NULL, local_address TEXT NOT NULL, local_port INTEGER NOT NULL,
            remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL, minute INTEGER NOT NULL,
            packets_sent INTEGER NOT NULL, packets_received INTEGER NOT NULL, bytes_sent INTEGER NOT NULL,
            bytes_received INTEGER NOT NULL, syn INTEGER NOT NULL, fin INTEGER NOT NULL, rst INTEGER NOT NULL,
            server_name TEXT, alpn TEXT, tls_version INTEGER,
            UNIQUE ({FlowKeyColumns})
        );
        CREATE INDEX packet_flows_minute ON packet_flows (minute);
        """;

    private void SavePackets(
        IReadOnlyCollection<PacketRecord> packets, IReadOnlyCollection<PacketFlow> flows, SqliteTransaction transaction)
    {
        if (packets.Count > 0)
        {
            _packetInsert ??= Prepared("packets", PacketColumns, "");
            _packetInsert.Transaction = transaction;
            foreach (var p in packets)
            {
                Run(_packetInsert,
                    p.TimeUtc.ToFileTimeUtc(), (int)p.Direction, p.Protocol, p.LocalAddress, p.LocalPort,
                    p.RemoteAddress, p.RemotePort, p.Length, (int)p.Flags, p.Info);
            }

            // Zeilennummern wachsen mit jeder Zeile; alles unterhalb des Fensters ist zu alt. Ohne Zählen.
            using var trim = Command(
                "DELETE FROM packets WHERE id <= (SELECT MAX(id) FROM packets) - $limit",
                transaction,
                ("$limit", _maxPacketRows));
            trim.ExecuteNonQuery();
        }

        if (flows.Count > 0)
        {
            _flowUpsert ??= Prepared(
                "packet_flows",
                FlowColumns,
                $"""
                ON CONFLICT ({FlowKeyColumns}) DO UPDATE SET
                    packets_sent = packets_sent + excluded.packets_sent,
                    packets_received = packets_received + excluded.packets_received,
                    bytes_sent = bytes_sent + excluded.bytes_sent,
                    bytes_received = bytes_received + excluded.bytes_received,
                    syn = syn + excluded.syn,
                    fin = fin + excluded.fin,
                    rst = rst + excluded.rst,
                    server_name = COALESCE(excluded.server_name, server_name),
                    alpn = COALESCE(excluded.alpn, alpn),
                    tls_version = COALESCE(excluded.tls_version, tls_version)
                """);
            _flowUpsert.Transaction = transaction;
            foreach (var f in flows)
            {
                Run(_flowUpsert,
                    f.Protocol, f.LocalAddress, f.LocalPort, f.RemoteAddress, f.RemotePort, f.MinuteUtc.ToFileTimeUtc(),
                    f.PacketsSent, f.PacketsReceived, f.BytesSent, f.BytesReceived, f.SynCount, f.FinCount, f.RstCount,
                    f.ServerName, f.Alpn, f.TlsVersion);
            }
        }
    }

    private void DeleteExpiredPackets(DateTime nowUtc)
    {
        var cutoff = (nowUtc - _packetRetention).ToFileTimeUtc();
        Execute("DELETE FROM packets WHERE time < $cutoff", ("$cutoff", cutoff));
        Execute("DELETE FROM packet_flows WHERE minute < $cutoff", ("$cutoff", cutoff));
        _nextPacketRetention = nowUtc + PacketRetentionInterval;
    }

    // Erst einzelne Pakete, dann Flüsse.
    private int DeleteOldestPackets()
    {
        var deleted = Execute(
            "DELETE FROM packets WHERE id IN (SELECT id FROM packets ORDER BY id LIMIT $limit)", ("$limit", PacketDeleteBatch));
        return deleted > 0
            ? deleted
            : Execute(
                "DELETE FROM packet_flows WHERE id IN (SELECT id FROM packet_flows ORDER BY minute, id LIMIT $limit)",
                ("$limit", PacketDeleteBatch));
    }

    private SqliteCommand Prepared(string table, string columns, string conflict)
    {
        var names = columns.Split(", ");
        var command = _connection.CreateCommand();
        command.CommandText =
            $"""
            INSERT INTO {table} ({columns}) VALUES ({string.Join(", ", names.Select(column => "$" + column))})
            {conflict}
            """;
        foreach (var column in names)
        {
            command.Parameters.Add(new SqliteParameter { ParameterName = "$" + column });
        }

        return command;
    }

    private static void Run(SqliteCommand command, params ReadOnlySpan<object?> values)
    {
        for (var i = 0; i < values.Length; i++)
        {
            command.Parameters[i].Value = values[i] ?? DBNull.Value;
        }

        command.ExecuteNonQuery();
    }

    private List<PacketRecord> ReadPackets(string filter, params (string Name, object? Value)[] parameters)
    {
        using var command = Command($"SELECT {PacketColumns} FROM packets {filter} ORDER BY time, id", null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<PacketRecord>();
        while (reader.Read())
        {
            result.Add(new PacketRecord(
                DateTime.FromFileTimeUtc(reader.GetInt64(0)),
                (ConnectionDirection)reader.GetInt32(1),
                reader.GetInt32(2),
                reader.GetString(3),
                reader.GetInt32(4),
                reader.GetString(5),
                reader.GetInt32(6),
                reader.GetInt32(7),
                (TcpControl)reader.GetInt32(8),
                reader.GetString(9)));
        }

        return result;
    }

    private List<PacketFlow> ReadPacketFlows(string filter, params (string Name, object? Value)[] parameters)
    {
        using var command = Command($"SELECT {FlowColumns} FROM packet_flows {filter} ORDER BY minute, id", null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<PacketFlow>();
        while (reader.Read())
        {
            result.Add(new PacketFlow(
                DateTime.FromFileTimeUtc(reader.GetInt64(5)),
                reader.GetInt32(0),
                reader.GetString(1),
                reader.GetInt32(2),
                reader.GetString(3),
                reader.GetInt32(4),
                reader.GetInt64(6),
                reader.GetInt64(7),
                reader.GetInt64(8),
                reader.GetInt64(9),
                reader.GetInt64(10),
                reader.GetInt64(11),
                reader.GetInt64(12),
                Text(reader, 13),
                Text(reader, 14),
                reader.IsDBNull(15) ? null : reader.GetInt32(15)));
        }

        return result;
    }
}
