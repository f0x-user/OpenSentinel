using System.IO.Compression;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Storage;

public enum AcknowledgeResult
{
    /// <summary>Es gibt die Warnung nicht, oder ihre Stufe ist höher als die gesehene.</summary>
    Rejected,
    AlreadyAcknowledged,
    Acknowledged,
}

/// <summary>Zeitleiste und Einschränkungen einer Warnung, als JSON gespeichert.</summary>
internal sealed record AlertDetails(IReadOnlyList<AlertStep> Steps, IReadOnlyList<LocalText> Caveats);

[JsonSerializable(typeof(AlertDetails))]
internal sealed partial class AlertJson : JsonSerializerContext;

// Warnungen und Lernstand ab Schema 4, Einzelheiten seit Schema 6 komprimiert. Die Größengrenze löscht sie nicht,
// stattdessen gelten eigene Obergrenzen.
public sealed partial class ProcessStore
{
    internal const int AlertSchemaVersion = 4;
    public const int HighAlertRetentionDays = 365;
    internal const int MaxInformationAlerts = 300;
    internal const int MaxLowAlerts = 1000;
    internal const int MaxMediumAlerts = 2000;
    internal const int MaxHighAlerts = 5000;
    internal const int MaxBaselineEntries = 50_000;

    // Gemerkte Merkmale je Programm: eigene Obergrenze und Aufbewahrung, damit ein seltenes Programm beim
    // nächsten Update noch eine Vorgeschichte hat.
    internal const int MaxFeatureEntries = 100_000;
    internal const int FeatureRetentionDays = 180;

    // Pfade können 32.767 Zeichen lang sein; damit ließe sich der Platz aller anderen Daten belegen.
    internal const int MaxAlertText = 1024;

    // Übergroße Zeitleisten werden stufenweise gekürzt, damit wenige Warnungen nicht alle älteren verdrängen.
    internal const int MaxDetailBytes = 64 * 1024;
    private static readonly (int Text, int Files)[] DetailLimits = [(MaxAlertText, 20), (256, 5), (60, 1)];

    // Ohne Maskierung der Umlaute; das JSON bleibt in der Datenbank.
    private static readonly AlertJson Json = new(new JsonSerializerOptions
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new StoredTextConverter() },
    });

    // Anteile der Größengrenze je Stufe; „hoch“ und „kritisch“ zählen zusammen.
    private const int InformationAlertShare = 100;
    private const int LowAlertShare = 40;
    private const int MediumAlertShare = 20;
    private const int HighAlertShare = 5;
    private const long MinInformationBytes = 1024 * 1024;
    private const long MinAlertBytes = 5 * 1024 * 1024;

    private static readonly LocalText TimelineRemoved = LocalText.Of("caveat.timelineRemoved");

    private const string AlertColumns =
        "id, created, first, last, level, confidence, score, title, pid, process_created, program, reason, occurrences, details";

    private void MigrateToSchema4(SqliteTransaction transaction)
    {
        using var command = Command(
            """
            CREATE TABLE alerts (
                id TEXT PRIMARY KEY, created INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
                level INTEGER NOT NULL, confidence INTEGER NOT NULL, score INTEGER NOT NULL, title TEXT NOT NULL,
                pid INTEGER NOT NULL, process_created INTEGER NOT NULL, program TEXT NOT NULL, reason TEXT NOT NULL,
                occurrences INTEGER NOT NULL, details TEXT NOT NULL
            );
            CREATE INDEX alerts_last ON alerts (last);
            CREATE TABLE baseline (
                kind INTEGER NOT NULL, program TEXT NOT NULL, target TEXT NOT NULL, first INTEGER NOT NULL,
                last INTEGER NOT NULL, PRIMARY KEY (kind, program, target)
            ) WITHOUT ROWID;
            PRAGMA user_version = 4;
            """,
            transaction);
        command.ExecuteNonQuery();
    }

    public IReadOnlyList<Alert> ReadAlerts() => ReadAlerts(_connection);

    public Alert? ReadAlert(Guid id) => ReadAlerts(_connection, "WHERE id = $id", ("$id", id.ToString())) is [var alert] ? alert : null;

    public IReadOnlyList<BaselineEntry> ReadBaseline()
    {
        using var command = Command("SELECT kind, program, target, first, last FROM baseline");
        using var reader = command.ExecuteReader();
        var result = new List<BaselineEntry>();
        while (reader.Read())
        {
            result.Add(new BaselineEntry(
                (BaselineKind)reader.GetInt32(0),
                reader.GetString(1),
                reader.GetString(2),
                DateTime.FromFileTimeUtc(reader.GetInt64(3)),
                DateTime.FromFileTimeUtc(reader.GetInt64(4))));
        }

        return result;
    }

    internal static List<Alert> ReadAlerts(
        SqliteConnection connection, string filter = "", params (string Name, object? Value)[] parameters)
    {
        using var command = Command(
            connection, $"SELECT {AlertColumns} FROM alerts {filter} ORDER BY created, first, id", null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<Alert>();
        while (reader.Read())
        {
            var details = Deserialize(reader.GetValue(13));
            result.Add(new Alert(
                Guid.Parse(reader.GetString(0)),
                DateTime.FromFileTimeUtc(reader.GetInt64(1)),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                DateTime.FromFileTimeUtc(reader.GetInt64(3)),
                (RiskLevel)reader.GetInt32(4),
                (Confidence)reader.GetInt32(5),
                reader.GetInt32(6),
                LocalText.FromStorage(reader.GetString(7)),
                new ProcessKey(reader.GetInt32(8), DateTime.FromFileTimeUtc(reader.GetInt64(9))),
                reader.GetString(10),
                LocalText.FromStorage(reader.GetString(11)),
                details.Steps,
                details.Caveats,
                reader.GetInt32(12)));
        }

        return result;
    }

    /// <summary>
    /// Merkt eine Warnung als gesehen vor, wenn ihre Stufe nicht höher ist als <paramref name="seen"/>. Der erste
    /// Zeitpunkt bleibt. Steigt die Stufe später oder kommt ein Merkmal oder ein neues Ziel hinzu, gilt sie wieder als offen.
    /// </summary>
    public AcknowledgeResult Acknowledge(Guid id, RiskLevel seen, DateTime nowUtc)
    {
        const string Match = "WHERE id = $id AND level <= $level";
        (string, object?)[] parameters = [("$id", id.ToString()), ("$level", (int)seen)];
        if (Execute(
            $"UPDATE alerts SET acknowledged = $now {Match} AND acknowledged IS NULL", [.. parameters, ("$now", nowUtc.ToFileTimeUtc())]) > 0)
        {
            return AcknowledgeResult.Acknowledged;
        }

        using var command = Command($"SELECT EXISTS (SELECT 1 FROM alerts {Match})", null, parameters);
        return (long)command.ExecuteScalar()! == 1 ? AcknowledgeResult.AlreadyAcknowledged : AcknowledgeResult.Rejected;
    }

    private void SaveAlerts(
        IReadOnlyCollection<Alert> alerts, IReadOnlyCollection<BaselineEntry> baseline, SqliteTransaction transaction)
    {
        foreach (var alert in alerts)
        {
            using var command = Command(
                $"""
                INSERT INTO alerts ({AlertColumns}) VALUES ($id, $created, $first, $last, $level, $confidence, $score, $title,
                    $pid, $processCreated, $program, $reason, $occurrences, $details)
                ON CONFLICT (id) DO UPDATE SET
                    created = excluded.created, first = excluded.first, last = excluded.last, level = excluded.level,
                    confidence = excluded.confidence, score = excluded.score, title = excluded.title, pid = excluded.pid,
                    process_created = excluded.process_created, program = excluded.program, reason = excluded.reason,
                    occurrences = excluded.occurrences, details = excluded.details,
                    acknowledged = CASE WHEN $reopen OR excluded.level > level OR excluded.score > score THEN NULL ELSE acknowledged END
                """,
                transaction,
                ("$id", alert.Id.ToString()),
                ("$reopen", HasNewFeature(alert, transaction)),
                ("$created", alert.CreatedUtc.ToFileTimeUtc()),
                ("$first", alert.FirstUtc.ToFileTimeUtc()),
                ("$last", alert.LastUtc.ToFileTimeUtc()),
                ("$level", (int)alert.Level),
                ("$confidence", (int)alert.Confidence),
                ("$score", alert.Score),
                ("$title", alert.Title.ToStorage()),
                ("$pid", alert.Process.ProcessId),
                ("$processCreated", alert.Process.CreatedUtc.ToFileTimeUtc()),
                ("$program", Shorten(alert.Program, MaxAlertText)),
                ("$reason", alert.Reason.ToStorage()),
                ("$occurrences", alert.Occurrences),
                ("$details", Serialize(alert)));
            command.ExecuteNonQuery();
        }

        foreach (var entry in baseline)
        {
            using var command = Command(
                """
                INSERT INTO baseline (kind, program, target, first, last) VALUES ($kind, $program, $target, $first, $last)
                ON CONFLICT (kind, program, target) DO UPDATE SET
                    first = MIN(first, excluded.first), last = MAX(last, excluded.last)
                """,
                transaction,
                ("$kind", (int)entry.Kind),
                ("$program", entry.Program),
                ("$target", entry.Target),
                ("$first", entry.FirstUtc.ToFileTimeUtc()),
                ("$last", entry.LastUtc.ToFileTimeUtc()));
            command.ExecuteNonQuery();
        }

        if (alerts.Count > 0)
        {
            LimitAlerts(transaction);
        }
    }

    // Ob eine bestätigte Warnung etwas zeigt, das beim letzten Speichern noch nicht darin stand. Die Punkte allein
    // verraten es nicht: Ein weiteres Ziel derselben Art ändert sie nicht.
    private bool HasNewFeature(Alert alert, SqliteTransaction transaction)
    {
        using var command = Command(
            "SELECT details FROM alerts WHERE id = $id AND acknowledged IS NOT NULL", transaction, ("$id", alert.Id.ToString()));
        // Ohne gespeicherte Zeitleiste ist kein Vergleich möglich.
        return command.ExecuteScalar() is { } stored
            && Deserialize(stored).Steps is { Count: > 0 } known
            && !Features(alert.Steps).IsSubsetOf(Features(known));

        static HashSet<(IndicatorKind, string?)> Features(IEnumerable<AlertStep> steps) =>
            [.. steps.Where(step => step.Indicator is not null)
                .Select(step => (step.Indicator!.Value, step.Target is { } target ? DestinationName.ShortenOrAddress(target) : null))];
    }

    /// <summary>
    /// Getrennt nach Information, Niedrig, Mittel und ab „hoch“: Eine Flut in einer Stufe verdrängt keine andere.
    /// Unter „hoch“ gehen die ältesten. Ab „hoch“ gehen zuerst bestätigte. Offene verlieren vorher nur ihre Zeitleiste und werden erst jenseits der
    /// Höchstzahl gelöscht, beginnend beim Programm mit den meisten: Eine Flut verdrängt so zuerst sich selbst.
    /// </summary>
    private void LimitAlerts(SqliteTransaction transaction)
    {
        const string Low = "ORDER BY last DESC, id";
        const string High = "ORDER BY acknowledged IS NOT NULL, IIF(acknowledged IS NULL, place, 0), last DESC, id";
        (string, object?)[] parameters =
        [
            ("$high", (int)RiskLevel.High),
            ("$information", (int)RiskLevel.Information),
            ("$low", (int)RiskLevel.Low),
            ("$medium", (int)RiskLevel.Medium),
            ("$informationCount", MaxInformationAlerts),
            ("$informationBytes", Math.Max(_maxBytes / InformationAlertShare, MinInformationBytes)),
            ("$lowCount", MaxLowAlerts),
            ("$lowBytes", Math.Max(_maxBytes / LowAlertShare, MinAlertBytes)),
            ("$mediumCount", MaxMediumAlerts),
            ("$mediumBytes", Math.Max(_maxBytes / MediumAlertShare, MinAlertBytes)),
            ("$highCount", MaxHighAlerts),
            ("$highBytes", Math.Max(_maxBytes / HighAlertShare, MinAlertBytes)),
            ("$stub", Compress(new AlertDetails([], [TimelineRemoved]))),
        ];
        var deleted = 0;
        foreach (var level in (string[])["information", "low", "medium"])
        {
            deleted += Run(
                $"DELETE FROM alerts WHERE id IN (SELECT id FROM ({Ranked($"level = ${level}", Low)}) WHERE number > ${level}Count OR bytes > ${level}Bytes)");
        }

        var severe = Ranked("level >= $high", High);
        deleted += Run(
            $"DELETE FROM alerts WHERE id IN (SELECT id FROM ({severe}) WHERE number > $highCount OR (acknowledged IS NOT NULL AND bytes > $highBytes))");
        var stripped = Run(
            $"UPDATE alerts SET details = $stub WHERE octet_length(details) > octet_length($stub) AND id IN (SELECT id FROM ({severe}) WHERE bytes > $highBytes)");

        if (deleted > 0)
        {
            NoteLoss(GapKind.StateEvicted, GapSource.Process, LocalText.Of("gap.alertsDeleted"), deleted, null, null, transaction);
        }

        if (stripped > 0)
        {
            NoteLoss(GapKind.StateEvicted, GapSource.Process, LocalText.Of("gap.timelinesRemoved"), stripped, null, null, transaction);
        }

        static string Ranked(string condition, string order) =>
            $"""
            SELECT id, acknowledged, ROW_NUMBER() OVER ({order}) AS number,
                SUM(octet_length(details)) OVER ({order} ROWS UNBOUNDED PRECEDING) AS bytes
            FROM (SELECT id, last, acknowledged, details,
                ROW_NUMBER() OVER (PARTITION BY acknowledged IS NULL, program COLLATE NOCASE ORDER BY last DESC, id) AS place
                FROM alerts WHERE {condition})
            """;

        int Run(string sql)
        {
            using var command = Command(sql, transaction, parameters);
            return command.ExecuteNonQuery();
        }
    }

    // Einzelheiten als gzip: rund ein Zehntel des Platzes. Bis Schema 5 stand dort das JSON selbst.
    private void MigrateToSchema6(SqliteTransaction transaction)
    {
        var details = new List<(string Id, string Json)>();
        using (var select = Command("SELECT id, details FROM alerts WHERE typeof(details) = 'text'", transaction))
        using (var reader = select.ExecuteReader())
        {
            while (reader.Read())
            {
                details.Add((reader.GetString(0), reader.GetString(1)));
            }
        }

        foreach (var (id, json) in details)
        {
            using var update = Command(
                "UPDATE alerts SET details = $details WHERE id = $id", transaction,
                ("$details", Compress(Encoding.UTF8.GetBytes(json))), ("$id", id));
            update.ExecuteNonQuery();
        }

        using var version = Command("PRAGMA user_version = 6", transaction);
        version.ExecuteNonQuery();
    }

    private static byte[] Serialize(Alert alert)
    {
        byte[] json = [];
        foreach (var (text, files) in DetailLimits)
        {
            var steps = alert.Steps.Select(step => Shorten(step, text, files)).ToArray();
            json = JsonSerializer.SerializeToUtf8Bytes(new AlertDetails(steps, alert.Caveats), Json.AlertDetails);
            if (json.Length <= MaxDetailBytes)
            {
                break;
            }
        }

        return Compress(json);
    }

    private static byte[] Compress(AlertDetails details) => Compress(JsonSerializer.SerializeToUtf8Bytes(details, Json.AlertDetails));

    private static byte[] Compress(byte[] json)
    {
        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.Optimal))
        {
            gzip.Write(json);
        }

        return buffer.ToArray();
    }

    /// <summary>Die gespeicherte Zeitleiste als JSON; bis Schema 5 stand sie unkomprimiert dort.</summary>
    internal static byte[] DetailsJson(object stored)
    {
        if (stored is not byte[] compressed)
        {
            return Encoding.UTF8.GetBytes((string)stored);
        }

        using var gzip = new GZipStream(new MemoryStream(compressed), CompressionMode.Decompress);
        using var json = new MemoryStream();
        gzip.CopyTo(json);
        return json.ToArray();
    }

    private static AlertDetails Deserialize(object stored)
    {
        AlertDetails? details;
        if (stored is byte[] compressed)
        {
            using var gzip = new GZipStream(new MemoryStream(compressed), CompressionMode.Decompress);
            details = JsonSerializer.Deserialize(gzip, Json.AlertDetails);
        }
        else
        {
            details = JsonSerializer.Deserialize((string)stored, Json.AlertDetails);
        }

        return details ?? throw new JsonException("Warnung ohne Zeitleiste.");
    }

    private static AlertStep Shorten(AlertStep step, int text, int files) => step with
    {
        Program = Shorten(step.Program, text),
        Text = step.Text.Shorten(Math.Max(text, 256)),
        Target = step.Target is null ? null : Shorten(step.Target, Math.Max(text, 256)),
        Files = [.. step.Files.Take(files).Select(file => Shorten(file, text))],
    };

    private static string Shorten(string text, int length) => text.Length <= length ? text : text[..(length - 1)] + "…";

    private void ApplyAlertRetention(DateTime nowUtc)
    {
        Execute(
            "DELETE FROM alerts WHERE (level < $high AND last < $cutoff) OR last < $highCutoff",
            ("$high", (int)RiskLevel.High),
            ("$cutoff", (nowUtc - _retention).ToFileTimeUtc()),
            ("$highCutoff", (nowUtc - TimeSpan.FromDays(HighAlertRetentionDays)).ToFileTimeUtc()));
        using (var transaction = _connection.BeginTransaction())
        {
            LimitAlerts(transaction);
            transaction.Commit();
        }

        // Der erste Start bleibt, sonst begänne die Lernzeit von vorn. Die Merkmale je Programm haben eigene Grenzen.
        Execute(
            "DELETE FROM baseline WHERE kind > $start AND kind < $feature AND last < $cutoff",
            ("$start", (int)BaselineKind.Start),
            ("$feature", (int)BaselineKind.KnownProgram),
            ("$cutoff", (nowUtc - _retention).ToFileTimeUtc()));
        Execute(
            "DELETE FROM baseline WHERE kind >= $feature AND last < $cutoff",
            ("$feature", (int)BaselineKind.KnownProgram),
            ("$cutoff", (nowUtc - TimeSpan.FromDays(FeatureRetentionDays)).ToFileTimeUtc()));
        LimitBaseline("kind > $start AND kind < $feature", MaxBaselineEntries - 1);
        LimitBaseline("kind >= $feature", MaxFeatureEntries);
    }

    private void LimitBaseline(string condition, int limit) => Execute(
        $"""
        DELETE FROM baseline WHERE (kind, program, target) IN
            (SELECT kind, program, target FROM baseline WHERE {condition} ORDER BY last DESC LIMIT -1 OFFSET $limit)
        """,
        ("$start", (int)BaselineKind.Start),
        ("$feature", (int)BaselineKind.KnownProgram),
        ("$limit", limit));
}
