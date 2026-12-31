using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

public enum AcknowledgeResult
{
    /// <summary>Es gibt die Warnung nicht, oder ihre Stufe ist höher als die gesehene.</summary>
    Rejected,
    AlreadyAcknowledged,
    Acknowledged,
}

/// <summary>Zeitleiste und Einschränkungen einer Warnung, als JSON gespeichert.</summary>
internal sealed record AlertDetails(IReadOnlyList<AlertStep> Steps, IReadOnlyList<string> Caveats);

[JsonSerializable(typeof(AlertDetails))]
internal sealed partial class AlertJson : JsonSerializerContext;

// Warnungen und Lernstand ab Schema 4. Die Größengrenze löscht sie nicht, stattdessen gelten eigene Obergrenzen.
public sealed partial class ProcessStore
{
    internal const int AlertSchemaVersion = 4;
    public const int HighAlertRetentionDays = 365;
    internal const int MaxLowAlerts = 2000;
    internal const int MaxHighAlerts = 5000;
    internal const int MaxBaselineEntries = 50_000;

    // Pfade können 32.767 Zeichen lang sein; damit ließe sich der Platz aller anderen Daten belegen.
    internal const int MaxAlertText = 1024;

    // Übergroße Zeitleisten werden stufenweise gekürzt, damit wenige Warnungen nicht alle älteren verdrängen.
    internal const int MaxDetailBytes = 64 * 1024;
    private static readonly (int Text, int Files)[] DetailLimits = [(MaxAlertText, 20), (256, 5), (60, 1)];

    // Ohne Maskierung der Umlaute; das JSON bleibt in der Datenbank.
    private static readonly AlertJson Json = new(new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    // Anteile der Größengrenze für Warnungen unter und ab „hoch“.
    private const int LowAlertShare = 20;
    private const int HighAlertShare = 5;
    private const long MinAlertBytes = 5 * 1024 * 1024;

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
            var details = JsonSerializer.Deserialize(reader.GetString(13), AlertJson.Default.AlertDetails)
                ?? throw new JsonException("Warnung ohne Zeitleiste.");
            result.Add(new Alert(
                Guid.Parse(reader.GetString(0)),
                DateTime.FromFileTimeUtc(reader.GetInt64(1)),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                DateTime.FromFileTimeUtc(reader.GetInt64(3)),
                (RiskLevel)reader.GetInt32(4),
                (Confidence)reader.GetInt32(5),
                reader.GetInt32(6),
                reader.GetString(7),
                new ProcessKey(reader.GetInt32(8), DateTime.FromFileTimeUtc(reader.GetInt64(9))),
                reader.GetString(10),
                reader.GetString(11),
                details.Steps,
                details.Caveats,
                reader.GetInt32(12)));
        }

        return result;
    }

    /// <summary>
    /// Merkt eine Warnung als gesehen vor, wenn ihre Stufe nicht höher ist als <paramref name="seen"/>. Der erste
    /// Zeitpunkt bleibt. Steigt die Stufe später, gilt sie wieder als offen.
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
                    acknowledged = CASE WHEN excluded.level > level THEN NULL ELSE acknowledged END
                """,
                transaction,
                ("$id", alert.Id.ToString()),
                ("$created", alert.CreatedUtc.ToFileTimeUtc()),
                ("$first", alert.FirstUtc.ToFileTimeUtc()),
                ("$last", alert.LastUtc.ToFileTimeUtc()),
                ("$level", (int)alert.Level),
                ("$confidence", (int)alert.Confidence),
                ("$score", alert.Score),
                ("$title", alert.Title),
                ("$pid", alert.Process.ProcessId),
                ("$processCreated", alert.Process.CreatedUtc.ToFileTimeUtc()),
                ("$program", Shorten(alert.Program, MaxAlertText)),
                ("$reason", alert.Reason),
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

    // Älteste zuerst, getrennt nach unter „hoch“ und ab „hoch“: Viele kleine verdrängen keine schweren.
    private void LimitAlerts(SqliteTransaction? transaction)
    {
        var deleted = 0;
        foreach (var (condition, limit, share) in new[]
        {
            ("level < $high", MaxLowAlerts, LowAlertShare),
            ("level >= $high", MaxHighAlerts, HighAlertShare),
        })
        {
            using var command = Command(
                $"""
                DELETE FROM alerts WHERE id IN (SELECT id FROM (
                    SELECT id,
                        ROW_NUMBER() OVER (ORDER BY last DESC, id) AS number,
                        SUM(octet_length(details)) OVER (ORDER BY last DESC, id ROWS UNBOUNDED PRECEDING) AS bytes
                    FROM alerts WHERE {condition})
                WHERE number > $limit OR bytes > $bytes)
                """,
                transaction,
                ("$high", (int)RiskLevel.High),
                ("$limit", limit),
                ("$bytes", Math.Max(_maxBytes / share, MinAlertBytes)));
            deleted += command.ExecuteNonQuery();
        }

        if (deleted > 0)
        {
            using var gap = Command(
                "INSERT INTO monitoring_gaps (time, kind, count, text, source) VALUES ($time, $kind, $count, $text, $source)",
                transaction,
                ("$time", _time.GetUtcNow().UtcDateTime.ToFileTimeUtc()),
                ("$kind", (int)GapKind.StateEvicted),
                ("$count", deleted),
                ("$text", "Ältere Warnungen wurden wegen der Obergrenze gelöscht."),
                ("$source", (int)GapSource.Process));
            gap.ExecuteNonQuery();
        }
    }

    private static string Serialize(Alert alert)
    {
        var json = "";
        foreach (var (text, files) in DetailLimits)
        {
            var steps = alert.Steps.Select(step => Shorten(step, text, files)).ToArray();
            json = JsonSerializer.Serialize(new AlertDetails(steps, alert.Caveats), Json.AlertDetails);
            if (Encoding.UTF8.GetByteCount(json) <= MaxDetailBytes)
            {
                break;
            }
        }

        return json;
    }

    private static AlertStep Shorten(AlertStep step, int text, int files) => step with
    {
        Program = Shorten(step.Program, text),
        Text = Shorten(step.Text, Math.Max(text, 256)),
        Target = step.Target is null ? null : Shorten(step.Target, text),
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
        LimitAlerts(null);

        // Der erste Start bleibt, sonst begänne die Lernzeit von vorn.
        Execute(
            "DELETE FROM baseline WHERE kind <> $start AND last < $cutoff",
            ("$start", (int)BaselineKind.Start),
            ("$cutoff", (nowUtc - _retention).ToFileTimeUtc()));
        Execute(
            """
            DELETE FROM baseline WHERE (kind, program, target) IN
                (SELECT kind, program, target FROM baseline WHERE kind <> $start ORDER BY last DESC LIMIT -1 OFFSET $limit)
            """,
            ("$start", (int)BaselineKind.Start),
            ("$limit", MaxBaselineEntries - 1));
    }
}
