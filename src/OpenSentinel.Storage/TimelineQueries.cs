using System.Globalization;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Storage;

/// <summary>
/// Eine Abfrage je Ereignisart. Jede liefert höchstens einen Treffer mehr als verlangt, neueste zuerst. Werte aus
/// der Anfrage gehen nur als Parameter ein. Sammelzeilen ohne Pfad fehlen; sie stehen beim Prozess.
/// </summary>
internal static class TimelineQueries
{
    public static List<TimelineEntry> Read(SqliteConnection connection, TimelineKind kind, TimelineRequest request) => kind switch
    {
        TimelineKind.ProcessStart => Query(
            connection, request,
            "p.created, p.pid, p.created, p.image_path, p.command_line",
            "processes p", "p.created", ["p.image_path", "p.command_line"], "p",
            reader => Entry(kind, reader, Key("timeline.started"), Plain(reader, 3), Plain(reader, 4), null)),
        TimelineKind.ProcessEnd => Query(
            connection, request, "p.ended, p.pid, p.created, p.image_path, p.exit_code", "processes p", "p.ended", ["p.image_path"], "p",
            reader => Entry(
                kind, reader, Key("timeline.ended"), Plain(reader, 3),
                reader.IsDBNull(4)
                    ? Key("timeline.exitUnknown")
                    : LocalText.Of("timeline.exitCode", LocalText.Literal(reader.GetInt32(4).ToString(CultureInfo.InvariantCulture))),
                null)),
        TimelineKind.File => Query(
            connection, request,
            """
            a.minute, a.pid, a.created, p.image_path, a.attribution, a.path, a.new_path, a.opens, a.reads, a.bytes_read, a.writes,
            a.bytes_written, a.creates, a.overwrites, a.attribute_changes, a.deletes, a.renames, a.denied, a.failed, a.not_found
            """,
            "file_activity a" + Join, "a.minute", ["a.path", "a.new_path", "p.image_path"], "a",
            reader => Entry(kind, reader, FileAction(reader), LocalText.Literal(Moved(Text(reader, 5), Text(reader, 6))), Bytes(reader), Quality(reader, 4)),
            minutes: true, condition: "a.summary = 0"),
        TimelineKind.Registry => Query(
            connection, request,
            """
            a.minute, a.pid, a.created, p.image_path, a.attribution, a.path, a.value_name, a.opens, a.creates, a.deletes,
            a.set_values, a.delete_values, a.read_values, a.denied, a.failed, a.not_found
            """,
            "registry_activity a" + Join, "a.minute", ["a.path", "a.value_name", "p.image_path"], "a",
            reader => Entry(
                kind, reader, RegistryAction(reader), Plain(reader, 5),
                Text(reader, 6) is { Length: > 0 } value ? LocalText.Of("timeline.value", LocalText.Literal(value)) : LocalText.Empty,
                Quality(reader, 4)),
            minutes: true, condition: "a.summary = 0"),
        TimelineKind.Connection => Query(
            connection, request,
            """
            a.first, a.pid, a.created, p.image_path, a.attribution, a.host_name, a.remote_address, a.remote_port, a.protocol,
            a.direction, a.bytes_sent, a.bytes_received, a.failed
            """,
            "connections a" + Join, "a.first", ["a.host_name", "a.remote_address", "p.image_path"], "a",
            reader => Entry(kind, reader, ConnectionAction(reader), LocalText.Literal(Endpoint(reader)), Traffic(reader), Quality(reader, 4))),
        TimelineKind.Dns => Query(
            connection, request,
            "a.minute, a.pid, a.created, p.image_path, a.attribution, a.name, a.status, a.results",
            "dns_queries a" + Join, "a.minute", ["a.name", "a.results", "p.image_path"], "a",
            reader => Entry(
                kind, reader,
                reader.GetInt64(6) == 0
                    ? Key("timeline.dns")
                    : LocalText.Of("timeline.dnsNoResult", LocalText.Literal(reader.GetInt64(6).ToString(CultureInfo.InvariantCulture))),
                Plain(reader, 5), Plain(reader, 7), Quality(reader, 4)),
            minutes: true),
        TimelineKind.Alert => Query(
            connection, request, "a.created, a.pid, a.process_created, a.program, a.id, a.level, a.title, a.reason", "alerts a",
            "a.created", ["a.program"], "a",
            reader => Entry(kind, reader, Key("timeline.alert"), Stored(reader, 6), Stored(reader, 7), null) with
            {
                Level = (RiskLevel)reader.GetInt32(5),
                AlertId = Guid.Parse(reader.GetString(4)),
            },
            created: "process_created", localized: ["a.title", "a.reason"]),
        // Lücken und Einstellungen gehören zu keinem Prozess.
        TimelineKind.Gap => request.Process is not null ? [] : Query(
            connection, request, "a.time, NULL, NULL, NULL, a.source, a.count, a.text", "monitoring_gaps a", "a.time", [], null,
            reader => Entry(
                kind, reader, Key("timeline.gap"), Source(reader.GetInt32(4)),
                LocalText.Sentences([Stored(reader, 6), LocalText.Of("timeline.count", LocalText.Number(reader.GetInt64(5)))]), null),
            localized: ["a.text"]),
        TimelineKind.Configuration => request.Process is not null ? [] : Query(
            connection, request, "a.time, NULL, NULL, NULL, a.name, a.old, a.new", "configuration_changes a", "a.time",
            ["a.name", "a.old", "a.new"], null,
            reader => Entry(
                kind, reader, Key("timeline.settingChanged"), Plain(reader, 4),
                LocalText.Of("timeline.change", Plain(reader, 5), Plain(reader, 6)), null)),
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
        string created = "created",
        string[]? localized = null)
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
            var term = request.Search.Trim();
            var matches = searched.Select(column => $"{column} LIKE $search ESCAPE '\\'").ToList();
            parameters.Add(("$search", $"%{Escape(term)}%"));
            if (localized is not null)
            {
                // Spalten mit LocalText enthalten keine Sätze: Passende Kennungen werden über alle Sprachen bestimmt.
                var ids = Texts.Search(term);
                var names = ids.Select((_, index) => $"$id{index}").ToArray();
                parameters.AddRange(ids.Select((id, index) => ($"$id{index}", (object?)id)));
                matches.AddRange(localized.Select(column => LocalizedMatch(column, names)));
            }

            where += $" AND ({string.Join(" OR ", matches)})";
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

    // Bei JSON zählen nur die wörtlichen Werte und die passenden Kennungen, nicht Feldnamen oder andere Kennungen.
    // Ältere Zeilen enthalten den Satz selbst.
    private static string LocalizedMatch(string column, string[] ids)
    {
        var known = ids.Length == 0 ? "" : $" OR (key IS 'k' AND value IN ({string.Join(", ", ids)}))";
        return $"""
            CASE WHEN json_valid({column})
                THEN EXISTS (SELECT 1 FROM json_tree({column})
                    WHERE (type = 'text' AND key IS NOT 'k' AND value LIKE $search ESCAPE '\'){known})
                ELSE {column} LIKE $search ESCAPE '\'
            END
            """;
    }

    private static string Escape(string search) => search
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("%", "\\%", StringComparison.Ordinal)
        .Replace("_", "\\_", StringComparison.Ordinal);

    // Die ersten vier Spalten jeder Abfrage: Zeit, PID, Erstellungszeit, Programm.
    private static TimelineEntry Entry(
        TimelineKind kind, SqliteDataReader reader, LocalText action, LocalText target, LocalText detail, AttributionQuality? attribution) => new(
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

    private static LocalText Key(string id) => LocalText.Of(id);

    // Werte aus der Datenbank, die selbst nie übersetzt werden.
    private static LocalText Plain(SqliteDataReader reader, int column) => LocalText.Literal(Text(reader, column));

    private static LocalText Stored(SqliteDataReader reader, int column) => LocalText.FromStorage(Text(reader, column));

    private static LocalText FileAction(SqliteDataReader reader) => Actions(
        reader,
        // Eine Leseanforderung beweist nicht, dass der Inhalt verwendet wurde.
        (12, "action.created"), (13, "action.overwritten"), (10, "action.written"), (16, "action.renamed"), (15, "action.deleted"),
        (14, "action.attributes"), (8, "action.readRequested"), (17, "action.denied"), (18, "action.failed"), (19, "action.notFound"),
        (7, "action.opened"));

    private static LocalText RegistryAction(SqliteDataReader reader) => Actions(
        reader,
        (8, "action.keyCreated"), (9, "action.keyDeleted"), (10, "action.valueSet"), (11, "action.valueDeleted"), (12, "action.valueRead"),
        (13, "action.denied"), (14, "action.failed"), (15, "action.notFound"), (7, "action.keyOpened"));

    // Das Öffnen (letzter Eintrag) steht nur da, wenn sonst nichts geschah.
    private static LocalText Actions(SqliteDataReader reader, params (int Column, string Id)[] actions)
    {
        var found = actions[..^1].Where(action => reader.GetInt64(action.Column) > 0).Select(action => Key(action.Id)).ToArray();
        return found.Length > 0 ? LocalText.List(found) : Key(actions[^1].Id);
    }

    private static string Moved(string path, string newPath) => newPath.Length == 0 ? path : $"{path} → {newPath}";

    private static LocalText Bytes(SqliteDataReader reader)
    {
        var (read, written) = (reader.GetInt64(9), reader.GetInt64(11));
        List<LocalText> parts = [];
        if (read > 0)
        {
            parts.Add(LocalText.Of(read == 1 ? "timeline.bytesRead.One" : "timeline.bytesRead", LocalText.Number(read)));
        }

        if (written > 0)
        {
            parts.Add(LocalText.Of(written == 1 ? "timeline.bytesWritten.One" : "timeline.bytesWritten", LocalText.Number(written)));
        }

        return LocalText.List(parts);
    }

    private static LocalText ConnectionAction(SqliteDataReader reader)
    {
        var protocol = LocalText.Literal((NetworkProtocol)reader.GetInt32(8) == NetworkProtocol.Tcp ? "TCP" : "UDP");
        var action = (ConnectionDirection)reader.GetInt32(9) switch
        {
            ConnectionDirection.Outbound => LocalText.Of("timeline.outbound", protocol),
            ConnectionDirection.Inbound => LocalText.Of("timeline.inbound", protocol),
            _ => protocol,
        };
        return reader.GetBoolean(12) ? LocalText.List([action, Key("action.failed")]) : action;
    }

    private static string Endpoint(SqliteDataReader reader)
    {
        var address = Text(reader, 6);
        var endpoint = $"{(address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address)}:{reader.GetInt32(7).ToString(CultureInfo.InvariantCulture)}";
        return Text(reader, 5) is { Length: > 0 } host ? $"{host} ({endpoint})" : endpoint;
    }

    private static LocalText Traffic(SqliteDataReader reader)
    {
        var sent = reader.GetInt64(10);
        return LocalText.Of(
            sent == 1 ? "timeline.traffic.One" : "timeline.traffic", LocalText.Number(sent), LocalText.Number(reader.GetInt64(11)));
    }

    private static LocalText Source(int source) =>
        Key($"source.{(Enum.IsDefined((GapSource)source) ? (GapSource)source : GapSource.Modules)}");
}
