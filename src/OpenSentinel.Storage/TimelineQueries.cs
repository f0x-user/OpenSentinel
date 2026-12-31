using System.Globalization;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

/// <summary>
/// Eine Abfrage je Ereignisart. Jede liefert höchstens einen Treffer mehr als verlangt, neueste zuerst. Werte aus
/// der Anfrage gehen nur als Parameter ein. Sammelzeilen ohne Pfad fehlen; sie stehen beim Prozess.
/// </summary>
internal static class TimelineQueries
{
    private static readonly CultureInfo German = CultureInfo.GetCultureInfo("de-DE");

    public static List<TimelineEntry> Read(SqliteConnection connection, TimelineKind kind, TimelineRequest request) => kind switch
    {
        TimelineKind.ProcessStart => Query(
            connection, request,
            "p.created, p.pid, p.created, p.image_path, p.command_line",
            "processes p", "p.created", ["p.image_path", "p.command_line"], "p",
            reader => Entry(kind, reader, "Gestartet", Text(reader, 3), Text(reader, 4), null)),
        TimelineKind.ProcessEnd => Query(
            connection, request, "p.ended, p.pid, p.created, p.image_path, p.exit_code", "processes p", "p.ended", ["p.image_path"], "p",
            reader => Entry(
                kind, reader, "Beendet", Text(reader, 3),
                reader.IsDBNull(4) ? "Exitcode unbekannt" : $"Exitcode {reader.GetInt32(4).ToString(CultureInfo.InvariantCulture)}", null)),
        TimelineKind.File => Query(
            connection, request,
            """
            a.minute, a.pid, a.created, p.image_path, a.attribution, a.path, a.new_path, a.opens, a.reads, a.bytes_read, a.writes,
            a.bytes_written, a.creates, a.overwrites, a.attribute_changes, a.deletes, a.renames, a.denied, a.failed, a.not_found
            """,
            "file_activity a" + Join, "a.minute", ["a.path", "a.new_path", "p.image_path"], "a",
            reader => Entry(kind, reader, FileAction(reader), Moved(Text(reader, 5), Text(reader, 6)), Bytes(reader), Quality(reader, 4)),
            minutes: true, condition: "a.summary = 0"),
        TimelineKind.Registry => Query(
            connection, request,
            """
            a.minute, a.pid, a.created, p.image_path, a.attribution, a.path, a.value_name, a.opens, a.creates, a.deletes,
            a.set_values, a.delete_values, a.read_values, a.denied, a.failed, a.not_found
            """,
            "registry_activity a" + Join, "a.minute", ["a.path", "a.value_name", "p.image_path"], "a",
            reader => Entry(
                kind, reader, RegistryAction(reader), Text(reader, 5),
                Text(reader, 6) is { Length: > 0 } value ? $"Wert „{value}“" : "", Quality(reader, 4)),
            minutes: true, condition: "a.summary = 0"),
        TimelineKind.Connection => Query(
            connection, request,
            """
            a.first, a.pid, a.created, p.image_path, a.attribution, a.host_name, a.remote_address, a.remote_port, a.protocol,
            a.direction, a.bytes_sent, a.bytes_received, a.failed
            """,
            "connections a" + Join, "a.first", ["a.host_name", "a.remote_address", "p.image_path"], "a",
            reader => Entry(kind, reader, ConnectionAction(reader), Endpoint(reader), Traffic(reader), Quality(reader, 4))),
        TimelineKind.Dns => Query(
            connection, request,
            "a.minute, a.pid, a.created, p.image_path, a.attribution, a.name, a.status, a.results",
            "dns_queries a" + Join, "a.minute", ["a.name", "a.results", "p.image_path"], "a",
            reader => Entry(
                kind, reader, reader.GetInt64(6) == 0 ? "DNS-Anfrage" : $"DNS-Anfrage ohne Ergebnis ({reader.GetInt64(6)})",
                Text(reader, 5), Text(reader, 7), Quality(reader, 4)),
            minutes: true),
        TimelineKind.Alert => Query(
            connection, request, "a.created, a.pid, a.process_created, a.program, a.id, a.level, a.title, a.reason", "alerts a",
            "a.created", ["a.title", "a.program", "a.reason"], "a",
            reader => Entry(kind, reader, "Warnung", Text(reader, 6), Text(reader, 7), null) with
            {
                Level = (RiskLevel)reader.GetInt32(5),
                AlertId = Guid.Parse(reader.GetString(4)),
            },
            created: "process_created"),
        // Lücken und Einstellungen gehören zu keinem Prozess.
        TimelineKind.Gap => request.Process is not null ? [] : Query(
            connection, request, "a.time, NULL, NULL, NULL, a.source, a.count, a.text", "monitoring_gaps a", "a.time", ["a.text"], null,
            reader => Entry(kind, reader, "Überwachungslücke", Source(reader.GetInt32(4)), $"{Text(reader, 6)} Anzahl: {Number(reader.GetInt64(5))}", null)),
        TimelineKind.Configuration => request.Process is not null ? [] : Query(
            connection, request, "a.time, NULL, NULL, NULL, a.name, a.old, a.new", "configuration_changes a", "a.time",
            ["a.name", "a.old", "a.new"], null,
            reader => Entry(kind, reader, "Einstellung geändert", Text(reader, 4), $"„{Text(reader, 5)}“ → „{Text(reader, 6)}“", null)),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private const string Join = " LEFT JOIN processes p ON p.pid = a.pid AND p.created = a.created";

    // Alle Bausteine außer den Parametern stehen fest im Code.
    private static List<TimelineEntry> Query(
        SqliteConnection connection,
        TimelineRequest request,
        string columns,
        string tables,
        string time,
        string[] searched,
        string? processTable,
        Func<SqliteDataReader, TimelineEntry> create,
        bool minutes = false,
        string? condition = null,
        string created = "created")
    {
        var from = request.FromUtc.ToFileTimeUtc();
        List<(string, object?)> parameters =
        [
            // Die angebrochene erste Minute zählt mit.
            ("$from", minutes ? from - (from % TimeSpan.TicksPerMinute) : from),
            ("$to", request.ToUtc.ToFileTimeUtc()),
            ("$limit", request.Limit + 1),
        ];
        var where = $"{time} >= $from AND {time} <= $to";
        if (condition is not null)
        {
            where += $" AND {condition}";
        }

        if (!string.IsNullOrWhiteSpace(request.Search))
        {
            where += $" AND ({string.Join(" OR ", searched.Select(column => $"{column} LIKE $search ESCAPE '\\'"))})";
            parameters.Add(("$search", $"%{Escape(request.Search.Trim())}%"));
        }

        if (request.Process is { } process && processTable is not null)
        {
            where += $" AND {processTable}.pid = $pid AND {processTable}.{created} = $created";
            parameters.Add(("$pid", process.ProcessId));
            parameters.Add(("$created", process.CreatedUtc.ToFileTimeUtc()));
        }

        using var command = ProcessStore.Command(
            connection, $"SELECT {columns} FROM {tables} WHERE {where} ORDER BY {time} DESC LIMIT $limit", null, [.. parameters]);
        using var reader = command.ExecuteReader();
        var result = new List<TimelineEntry>();
        while (reader.Read())
        {
            result.Add(create(reader));
        }

        return result;
    }

    private static string Escape(string search) => search
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("%", "\\%", StringComparison.Ordinal)
        .Replace("_", "\\_", StringComparison.Ordinal);

    // Die ersten vier Spalten jeder Abfrage: Zeit, PID, Erstellungszeit, Programm.
    private static TimelineEntry Entry(
        TimelineKind kind, SqliteDataReader reader, string action, string target, string detail, AttributionQuality? attribution) => new(
            DateTime.FromFileTimeUtc(reader.GetInt64(0)),
            kind,
            reader.IsDBNull(1) ? null : reader.GetInt32(1),
            reader.IsDBNull(2) || reader.GetInt64(2) == 0 ? null : DateTime.FromFileTimeUtc(reader.GetInt64(2)),
            ProcessStore.Text(reader, 3),
            action,
            target,
            detail,
            attribution,
            null,
            null);

    private static string Text(SqliteDataReader reader, int column) => ProcessStore.Text(reader, column) ?? "";

    private static AttributionQuality Quality(SqliteDataReader reader, int column) => (AttributionQuality)reader.GetInt32(column);

    private static string FileAction(SqliteDataReader reader) => Actions(
        reader,
        // Eine Leseanforderung beweist nicht, dass der Inhalt verwendet wurde.
        (12, "erstellt"), (13, "überschrieben"), (10, "geschrieben"), (16, "umbenannt"), (15, "gelöscht"), (14, "Attribute geändert"),
        (8, "Lesen angefordert"), (17, "Zugriff verweigert"), (18, "fehlgeschlagen"), (19, "nicht gefunden"), (7, "geöffnet"));

    private static string RegistryAction(SqliteDataReader reader) => Actions(
        reader,
        (8, "Schlüssel erstellt"), (9, "Schlüssel gelöscht"), (10, "Wert gesetzt"), (11, "Wert gelöscht"), (12, "Wert gelesen"),
        (13, "Zugriff verweigert"), (14, "fehlgeschlagen"), (15, "nicht gefunden"), (7, "Schlüssel geöffnet"));

    // Das Öffnen (letzter Eintrag) steht nur da, wenn sonst nichts geschah.
    private static string Actions(SqliteDataReader reader, params (int Column, string Text)[] actions)
    {
        var found = actions[..^1].Where(action => reader.GetInt64(action.Column) > 0).Select(action => action.Text).ToArray();
        return found.Length > 0 ? string.Join(", ", found) : actions[^1].Text;
    }

    private static string Moved(string path, string newPath) => newPath.Length == 0 ? path : $"{path} → {newPath}";

    private static string Bytes(SqliteDataReader reader)
    {
        var (read, written) = (reader.GetInt64(9), reader.GetInt64(11));
        return string.Join(", ", new[]
        {
            read > 0 ? $"{Number(read)} Bytes gelesen" : "",
            written > 0 ? $"{Number(written)} Bytes geschrieben" : "",
        }.Where(text => text.Length > 0));
    }

    private static string ConnectionAction(SqliteDataReader reader)
    {
        var protocol = (NetworkProtocol)reader.GetInt32(8) == NetworkProtocol.Tcp ? "TCP" : "UDP";
        var direction = (ConnectionDirection)reader.GetInt32(9) switch
        {
            ConnectionDirection.Outbound => " ausgehend",
            ConnectionDirection.Inbound => " eingehend",
            _ => "",
        };
        return $"{protocol}{direction}{(reader.GetBoolean(12) ? ", fehlgeschlagen" : "")}";
    }

    private static string Endpoint(SqliteDataReader reader)
    {
        var address = Text(reader, 6);
        var endpoint = $"{(address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address)}:{reader.GetInt32(7).ToString(CultureInfo.InvariantCulture)}";
        return Text(reader, 5) is { Length: > 0 } host ? $"{host} ({endpoint})" : endpoint;
    }

    private static string Traffic(SqliteDataReader reader) =>
        $"{Number(reader.GetInt64(10))} Bytes gesendet, {Number(reader.GetInt64(11))} empfangen";

    private static string Source(int source) => (GapSource)source switch
    {
        GapSource.Process => "Prozesse",
        GapSource.File => "Dateien",
        GapSource.Registry => "Registry",
        GapSource.Network => "Netzwerk",
        GapSource.Packets => "Paketmitschnitt",
        GapSource.Wmi => "WMI-Abfragen",
        _ => "Bibliotheken",
    };

    private static string Number(long value) => value.ToString("N0", German);
}
