using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using SQLitePCL;

namespace OpenSentinel.Storage;

/// <summary>Zahlen für die Übersicht.</summary>
public sealed record StorageSummary(
    int RunningProcesses, int GapsLastDay, IReadOnlyList<AlertCount> Alerts, string AlertsRevision, long Bytes);

/// <summary>
/// Begrenzte Abfragen für die Oberfläche über eine eigene, nur lesende Verbindung. Läuft neben dem einen
/// Schreiber. Jede Verbindung hat eine Zeitgrenze, danach folgt eine <see cref="TimeoutException"/>. Nicht threadsicher.
/// </summary>
public sealed class HistoryReader : IDisposable
{
    public const int MaxProcesses = 5000;
    public const int MaxDetailRows = 300;
    public const int MaxAlerts = 1000;
    private const int MaxPath = 1024;

    // Unterbricht spätestens nach so vielen Schritten der Datenbank zur Prüfung der Zeit.
    private const int StepsPerCheck = 10_000;

    private readonly string _directory;
    private readonly SqliteConnection _connection;

    // Hält den Rückruf am Leben, solange die Verbindung ihn aufrufen kann.
    private readonly delegate_progress _expired;

    /// <param name="directory">Ordner einer vorhandenen Datenbank.</param>
    public HistoryReader(string directory, TimeSpan timeLimit)
    {
        _directory = directory;
        _connection = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = Path.Combine(directory, ProcessStore.FileName), Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        var end = Environment.TickCount64 + (long)timeLimit.TotalMilliseconds;
        _expired = _ => Environment.TickCount64 > end ? 1 : 0;
        try
        {
            _connection.Open();
            raw.sqlite3_progress_handler(_connection.Handle, StepsPerCheck, _expired, null);
        }
        catch (SqliteException exception)
        {
            _connection.Dispose();
            throw new StorageException($"Die Datenbank kann nicht gelesen werden: {exception.Message}", exception);
        }
    }

    public StorageSummary ReadSummary(DateTime nowUtc) => Guard(() =>
    {
        var counts = new List<AlertCount>();
        using (var command = Command("SELECT level, SUM(acknowledged IS NULL), COUNT(*) FROM alerts GROUP BY level ORDER BY level"))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                counts.Add(new AlertCount((RiskLevel)reader.GetInt32(0), reader.GetInt32(1), reader.GetInt32(2)));
            }
        }

        return new StorageSummary(
            (int)Scalar("SELECT COUNT(*) FROM processes WHERE ended IS NULL"),
            (int)Scalar("SELECT COUNT(*) FROM monitoring_gaps WHERE COALESCE(end_time, time) >= $from", ("$from", nowUtc.AddDays(-1).ToFileTimeUtc())),
            counts,
            Revision(),
            StorageFiles.Size(_directory));
    });

    public ProcessesResponse ReadRunningProcesses() => Guard(() =>
    {
        using var command = Command(
            """
            SELECT pid, created, parent_key_pid, parent_created, image_path, is_elevated, signature_status, signer
            FROM processes WHERE ended IS NULL ORDER BY created, pid LIMIT $limit
            """,
            ("$limit", MaxProcesses + 1));
        using var reader = command.ExecuteReader();
        var result = new List<ProcessSummary>();
        while (reader.Read())
        {
            result.Add(new ProcessSummary(
                new ProcessKey(reader.GetInt32(0), DateTime.FromFileTimeUtc(reader.GetInt64(1))),
                reader.IsDBNull(3) ? null : new ProcessKey(reader.GetInt32(2), DateTime.FromFileTimeUtc(reader.GetInt64(3))),
                Shorten(ProcessStore.Text(reader, 4)),
                reader.IsDBNull(5) ? null : reader.GetBoolean(5),
                reader.IsDBNull(6) ? null : (SignatureStatus)reader.GetInt32(6),
                Shorten(ProcessStore.Text(reader, 7))));
        }

        return new ProcessesResponse(Take(result, MaxProcesses, out var truncated), truncated);
    });

    /// <summary>Der Prozess mit seinen neuesten Aktivitäten, neueste zuerst, oder <see langword="null"/>.</summary>
    public ProcessDetailsResponse? ReadProcessDetails(ProcessKey key) => Guard(() =>
    {
        (string, object?)[] parameters =
        [
            ("$pid", key.ProcessId),
            ("$created", key.CreatedUtc.ToFileTimeUtc()),
            ("$limit", MaxDetailRows + 1),
        ];
        const string Process = "WHERE pid = $pid AND created = $created ";
        if (ProcessStore.ReadProcesses(_connection, Process, parameters[..2]) is not [var process])
        {
            return null;
        }

        const string Minutes = Process + "ORDER BY minute DESC, id DESC LIMIT $limit";
        var connections = Take(
            ProcessStore.ReadConnections(_connection, Process + "ORDER BY first DESC, id DESC LIMIT $limit", parameters),
            MaxDetailRows, out var moreConnections);
        var dns = Take(ProcessStore.ReadDnsQueries(_connection, Minutes, parameters), MaxDetailRows, out var moreDns);
        var files = Take(ProcessStore.ReadFileActivity(_connection, Minutes, parameters), MaxDetailRows, out var moreFiles);
        var registry = Take(ProcessStore.ReadRegistryActivity(_connection, Minutes, parameters), MaxDetailRows, out var moreRegistry);
        return new ProcessDetailsResponse(
            process with { ImagePath = Shorten(process.ImagePath) },
            connections,
            [.. dns.Select(query => query with { Results = Shorten(query.Results)! })],
            [.. files.Select(file => file with { Key = Shorten(file.Key) })],
            [.. registry.Select(entry => entry with { Key = Shorten(entry.Key) })],
            moreConnections || moreDns || moreFiles || moreRegistry);
    });

    public TimelineResponse ReadTimeline(TimelineRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Guard(() =>
        {
            var entries = request.Kinds.Distinct()
                .SelectMany(kind => TimelineQueries.Read(_connection, kind, request))
                .OrderByDescending(entry => entry.TimeUtc)
                .Select(entry => entry with
                {
                    Program = Shorten(entry.Program),
                    Action = entry.Action.Shorten(MaxPath),
                    Target = entry.Target.Shorten(MaxPath),
                    Detail = entry.Detail.Shorten(MaxPath),
                })
                .ToList();
            return new TimelineResponse(Take(entries, request.Limit, out var truncated), truncated);
        });
    }

    /// <summary>
    /// Offene zuerst berücksichtigt, dann nach Stufe, damit weder viele bestätigte noch viele leichte die übrigen
    /// verdrängen; sortiert nach Zeit.
    /// </summary>
    public AlertsResponse ReadAlertSummaries() => Guard(() =>
    {
        using var command = Command(
            """
            SELECT id, created, last, level, confidence, title, pid, program, reason, acknowledged FROM alerts
            ORDER BY acknowledged IS NOT NULL, level DESC, last DESC, id LIMIT $limit
            """,
            ("$limit", MaxAlerts + 1));
        using var reader = command.ExecuteReader();
        var result = new List<AlertSummary>();
        while (reader.Read())
        {
            result.Add(new AlertSummary(
                Guid.Parse(reader.GetString(0)),
                DateTime.FromFileTimeUtc(reader.GetInt64(1)),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                (RiskLevel)reader.GetInt32(3),
                (Confidence)reader.GetInt32(4),
                LocalText.FromStorage(reader.GetString(5)).Shorten(MaxPath),
                reader.GetInt32(6),
                Shorten(reader.GetString(7))!,
                LocalText.FromStorage(reader.GetString(8)).Shorten(MaxPath),
                reader.IsDBNull(9) ? null : DateTime.FromFileTimeUtc(reader.GetInt64(9))));
        }

        var kept = Take(result, MaxAlerts, out var truncated);
        return new AlertsResponse(Revision(), [.. kept.OrderByDescending(alert => alert.LastUtc)], truncated);
    });

    public AlertDetailsResponse? ReadAlert(Guid id) => Guard(() =>
    {
        if (ProcessStore.ReadAlerts(_connection, "WHERE id = $id", ("$id", id.ToString())) is not [var alert])
        {
            return null;
        }

        var acknowledged = Scalar("SELECT IFNULL(acknowledged, 0) FROM alerts WHERE id = $id", ("$id", id.ToString()));
        return new AlertDetailsResponse(alert, acknowledged == 0 ? null : DateTime.FromFileTimeUtc(acknowledged));
    });

    public void Dispose() => _connection.Dispose();

    // Jede Änderung einer Warnung ändert mindestens einen dieser Werte.
    private string Revision()
    {
        using var command = Command(
            """
            SELECT COUNT(*) || '-' || COUNT(acknowledged) || '-' || IFNULL(SUM(level), 0) || '-' || IFNULL(SUM(score), 0)
                || '-' || IFNULL(SUM(occurrences), 0) || '-' || IFNULL(MAX(last), 0) || '-' || IFNULL(MAX(created), 0)
            FROM alerts
            """);
        return (string)command.ExecuteScalar()!;
    }

    private static T Guard<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == raw.SQLITE_INTERRUPT)
        {
            throw new TimeoutException("Die Abfrage dauerte zu lange.", exception);
        }
        catch (Exception exception) when (exception is SqliteException or JsonException or FormatException or InvalidDataException)
        {
            throw new StorageException($"Die Datenbank kann nicht gelesen werden: {exception.Message}", exception);
        }
    }

    private static List<T> Take<T>(List<T> rows, int limit, out bool truncated)
    {
        truncated = rows.Count > limit;
        return truncated ? rows[..limit] : rows;
    }

    // Pfade können 32.767 Zeichen lang sein und würden die Antwort sprengen.
    private static string? Shorten(string? text) => text is { Length: > MaxPath } ? text[..(MaxPath - 1)] + "…" : text;

    private static Core.Activity.ActivityKey Shorten(Core.Activity.ActivityKey key) =>
        key with { Path = Shorten(key.Path)!, NewPath = Shorten(key.NewPath)!, ValueName = Shorten(key.ValueName)! };

    private SqliteCommand Command(string sql, params (string Name, object? Value)[] parameters) =>
        ProcessStore.Command(_connection, sql, null, parameters);

    private long Scalar(string sql, params (string Name, object? Value)[] parameters)
    {
        using var command = Command(sql, parameters);
        return Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }
}
