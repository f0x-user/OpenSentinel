using System.Diagnostics;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Storage;

// Aufbewahrung und Größengrenze. Läuft nach dem Speichern im selben Thread, in kleinen Schritten mit Zeitgrenze:
// So hält sie die Überwachung nicht auf, und keine offene Transaktion ist betroffen.
public sealed partial class ProcessStore
{
    private const int DeleteBatch = 2000;
    private const long MaxReserve = 64 * 1024 * 1024;

    // Anteil der Größengrenze, den der Paketmitschnitt behalten darf. Ohne ihn bliebe an der Grenze kein Paket übrig.
    private const int PacketShare = 10;

    private const int VacuumPages = 1024;
    private const long MaxWalBytes = 4 * 1024 * 1024;
    private static readonly TimeSpan RetentionInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan NormalBudget = TimeSpan.FromMilliseconds(100);

    // Nur solange die Grenze fast erreicht oder überschritten ist, etwa nachdem sie gesenkt wurde.
    private static readonly TimeSpan UrgentBudget = TimeSpan.FromSeconds(1);

    private static readonly TimeSpan NoteInterval = TimeSpan.FromHours(1);

    private static readonly LocalText ArchivedText = LocalText.Of("gap.archived");
    private static readonly LocalText DeletedText = LocalText.Of("gap.deleted");
    private static readonly LocalText ArchiveDeletedText = LocalText.Of("gap.archiveDeleted");
    private static readonly LocalText NotArchivedText = LocalText.Of("gap.notArchived");

    private static readonly Aged[] Packets =
        [new("packets", "time", GapSource.Packets), new("packet_flows", "minute", GapSource.Packets)];

    // Byte je Paket und je Fluss ohne Namen. Gemessen mit allen Indizes: 140 (IPv4) bis 240 (IPv6) und 180 bis 280.
    private static readonly long[] PacketRowBytes = [200, 300];

    private static readonly Aged[] Events =
    [
        new("file_activity", "minute", GapSource.File),
        new("registry_activity", "minute", GapSource.Registry),
        new("connections", "last", GapSource.Network),
        new("dns_queries", "minute", GapSource.Network),
        // Nur beendete: „ended“ fehlt bei laufenden. Ihre Aktivitäten sind älter und gehen deshalb vorher.
        new("processes", "ended", GapSource.Process, Batch: 100),
    ];

    // Nach dem Ende: Ein Vermerk kann einen langen Zeitraum umfassen und gilt, solange dieser in die Aufbewahrung reicht.
    private static readonly Aged Gaps = new("monitoring_gaps", "COALESCE(end_time, time)", GapSource.Process);

    // Alle Spalten mit Zeiten, auch die nur im Export gelesenen Tabellen.
    private static readonly HashSet<string> TimeColumns =
        ["created", "parent_created", "process_created", "acknowledged", "time", "end_time", "minute", "first", "last", "started", "ended"];

    private static readonly JsonWriterOptions ArchiveJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly Dictionary<(GapKind, GapSource, LocalText), (long Id, DateTime Until)> _notes = [];
    private readonly EventArchive _archive;
    private readonly long _maxArchiveBytes;
    private DateTime _nextRetention;

    /// <summary>Warum die letzte Bereinigung scheiterte. Das Gespeicherte ist davon nicht betroffen.</summary>
    public string? MaintenanceError { get; private set; }

    /// <summary>Löscht alles jenseits der Aufbewahrungszeit, ohne Zeitgrenze.</summary>
    public void ApplyRetention(DateTime nowUtc)
    {
        while (!RetentionStep(nowUtc, UrgentBudget))
        {
        }
    }

    /// <param name="saving">Wie lange das Speichern davor dauerte.</param>
    private void Maintain(TimeSpan saving)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        // Getrennt: Scheitert die Aufbewahrung, gilt die Größengrenze trotzdem.
        var retention = Attempt(() =>
        {
            // Pakete zuerst: Ihre kurze Frist soll nicht auf einen Rückstand der übrigen Daten warten.
            if (Deadline.IsDue(now, _nextPacketRetention, PacketRetentionInterval))
            {
                DeleteExpiredPackets(now, NormalBudget);
            }

            if (Deadline.IsDue(now, _nextRetention, RetentionInterval))
            {
                RetentionStep(now, NormalBudget);
            }
        });
        MaintenanceError = Attempt(() => EnforceSizeLimit(saving)) ?? retention;

        static string? Attempt(Action action)
        {
            try
            {
                action();
                return null;
            }
            // Eine beschädigte Datenbank lässt sich nicht bereinigen; das entscheidet der Aufrufer.
            catch (Exception exception) when (exception is SqliteException or IOException or UnauthorizedAccessException && !IsDamage(exception))
            {
                return exception.Message;
            }
        }
    }

    /// <returns>Falsch, wenn die Zeit nicht reichte; der nächste Aufruf macht weiter.</returns>
    private bool RetentionStep(DateTime nowUtc, TimeSpan budget)
    {
        var cutoff = nowUtc - _retention;
        var watch = Stopwatch.StartNew();
        foreach (var table in (Aged[])[.. Events, Gaps])
        {
            if (!DeleteExpired(table, cutoff, watch, budget))
            {
                return false;
            }
        }

        if (!DeleteExpiredPackets(nowUtc, budget))
        {
            return false;
        }

        ApplyAlertRetention(nowUtc);
        ApplyConfigurationRetention(nowUtc);
        _nextRetention = nowUtc + RetentionInterval;
        StorageFiles.DeleteDamagedBefore(_path, cutoff);
        _archive.DeleteBefore(cutoff);
        return true;
    }

    private bool DeleteExpired(Aged table, DateTime cutoffUtc, Stopwatch watch, TimeSpan budget)
    {
        while (Execute(
            $"DELETE FROM {table.Name} WHERE rowid IN (SELECT rowid FROM {table.Name} WHERE {table.Time} < $cutoff LIMIT $limit)",
            ("$cutoff", cutoffUtc.ToFileTimeUtc()),
            ("$limit", table.Batch)) == table.Batch)
        {
            if (watch.Elapsed > budget)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Hält Datenbank, Begleitdateien und Archive zusammen unter der Grenze. Ein Teil bleibt frei, damit auch der
    /// nächste Stapel und das Schreibprotokoll hineinpassen.
    /// </summary>
    private void EnforceSizeLimit(TimeSpan saving)
    {
        var reserve = Math.Min(_maxBytes / 5, MaxReserve);
        // Schon kurz vor der Grenze mit vollem Einsatz, denn der nächste Stapel kommt noch dazu.
        var urgent = TotalSize() > _maxBytes - (reserve / 3);
        // Liest gerade jemand, bleibt das Schreibprotokoll stehen; dann würde Verkleinern es nur vergrößern.
        var canShrink = !urgent || Checkpoint();
        // Verdrängen geht schneller als Einfügen: Mit derselben Zeit hält es auch bei großen Stapeln Schritt.
        var budget = urgent ? UrgentBudget : NormalBudget;
        budget = budget > saving ? budget : saving;
        var watch = Stopwatch.StartNew();

        LimitArchives();
        var onlyProtectedLeft = false;
        long[]? packetBytes = null;
        do
        {
            var evict = !onlyProtectedLeft && UsedBytes() > _maxBytes - _archive.Bytes - reserve;
            onlyProtectedLeft |= evict && !EvictOldest(packetBytes ??= PacketBytes());
            LimitArchives();
            // Nach Seiten gerechnet: Die Datei selbst schrumpft erst mit dem nächsten Übertragen des Schreibprotokolls.
            var excess = (Scalar("PRAGMA page_count") * Scalar("PRAGMA page_size")) + _archive.Bytes - (_maxBytes - (reserve * 2 / 3));
            var shrunk = canShrink && excess > 0 && Shrink(excess);
            if ((!evict || onlyProtectedLeft) && !shrunk)
            {
                break;
            }
        }
        while (watch.Elapsed < budget);

        // Lesen ständig andere mit, kürzt SQLite das Schreibprotokoll nicht von selbst.
        if (StorageFiles.Length(_path + "-wal") > MaxWalBytes || TotalSize() > _maxBytes)
        {
            Checkpoint();
        }

        while (onlyProtectedLeft && TotalSize() > _maxBytes && DeleteOldestArchive())
        {
        }
    }

    private void LimitArchives()
    {
        while (_archive.Bytes > _maxArchiveBytes && DeleteOldestArchive())
        {
        }
    }

    private long TotalSize() =>
        StorageFiles.Length(_path) + StorageFiles.Length(_path + "-wal") + StorageFiles.Length(_path + "-shm") + _archive.Bytes;

    private long UsedBytes() => (Scalar("PRAGMA page_count") - Scalar("PRAGMA freelist_count")) * Scalar("PRAGMA page_size");

    /// <summary>Überträgt das Schreibprotokoll und leert es. Wartet dafür kurz auf lesende Verbindungen.</summary>
    /// <returns>Falsch, wenn eine andere Verbindung immer noch liest.</returns>
    private bool Checkpoint() => Scalar("PRAGMA wal_checkpoint(TRUNCATE)") == 0;

    // Gibt freie Seiten an das Dateisystem zurück, je Aufruf höchstens einige MB.
    private bool Shrink(long bytes)
    {
        var free = Scalar("PRAGMA freelist_count");
        if (free == 0)
        {
            return false;
        }

        var pages = Math.Clamp((bytes / Scalar("PRAGMA page_size")) + 1, 1, VacuumPages);
        Execute(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({pages})"));
        return Scalar("PRAGMA freelist_count") < free;
    }

    // Zuerst der Paketmitschnitt, soweit er über seinem Anteil liegt, dann Ereignisse und beendete Prozesse nach Alter,
    // danach der Rest des Mitschnitts, zuletzt Lücken. Laufende Prozesse, Warnungen und Lernstand bleiben.
    private bool EvictOldest(long[] packetBytes)
    {
        if (packetBytes.Sum() > _maxBytes / PacketShare && EvictPackets(packetBytes))
        {
            return true;
        }

        var (oldest, first) = Events.Select(table => (table, Time: Oldest(table))).MinBy(entry => entry.Time ?? long.MaxValue);
        if (first is { } start)
        {
            Evict(oldest, start, archive: true);
            return true;
        }

        if (EvictPackets(packetBytes))
        {
            return true;
        }

        // Der Vermerk über den Verlust ist selbst eine Lücke und darf nicht wieder gelöscht werden.
        return Execute(
            $"DELETE FROM monitoring_gaps WHERE id IN (SELECT id FROM monitoring_gaps WHERE kind NOT IN ({(int)GapKind.DataArchived}, {(int)GapKind.DataDeleted}) ORDER BY time LIMIT $limit)",
            ("$limit", DeleteBatch)) is > 0 and var deleted
            && NoteLoss(GapKind.DataDeleted, GapSource.Process, DeletedText, deleted, null, null, null);
    }

    // Aus der größeren Tabelle: Flüsse sind klein und reichen weit zurück. Nach Alter wichen sie immer vor den Paketen,
    // ohne nennenswert Platz zu schaffen.
    private bool EvictPackets(long[] bytes)
    {
        var larger = bytes[0] >= bytes[1] ? 0 : 1;
        foreach (var index in (int[])[larger, 1 - larger])
        {
            if (Oldest(Packets[index]) is { } start)
            {
                Evict(Packets[index], start, archive: false);
                // Mitgerechnet statt neu gezählt; der nächste Aufruf der Bereinigung zählt wieder genau.
                bytes[index] -= Packets[index].Batch * PacketRowBytes[index];
                return true;
            }
        }

        return false;
    }

    // Geschätzt: Den genauen Platz je Tabelle liefert SQLite nur mit einer Zusatzfunktion, die hier fehlt. Namen zählen
    // mit ihrer Länge, denn sie kommen aus fremdem Verkehr: Sonst ließe sich der Anteil mit langen Namen überziehen.
    private long[] PacketBytes() =>
    [
        Scalar($"SELECT COUNT(*) * {PacketRowBytes[0]} + COALESCE(SUM(OCTET_LENGTH(info)), 0) FROM packets"),
        Scalar($"SELECT COUNT(*) * {PacketRowBytes[1]} + COALESCE(SUM(COALESCE(OCTET_LENGTH(server_name), 0) + COALESCE(OCTET_LENGTH(alpn), 0)), 0) FROM packet_flows"),
    ];

    private long? Oldest(Aged table, SqliteTransaction? transaction = null)
    {
        using var command = Command($"SELECT MIN({table.Time}) FROM {table.Name}", transaction);
        return command.ExecuteScalar() as long?;
    }

    // Endgültig gelöscht wird erst, wenn das Archiv auf dem Datenträger steht: Nach einem Absturz dazwischen steht etwas
    // doppelt da, aber nichts fehlt. Lässt sich nicht löschen, wird auch nichts archiviert.
    private void Evict(Aged table, long first, bool archive)
    {
        var day = DateTime.FromFileTimeUtc(first).Date;
        var rows = $"FROM {table.Name} WHERE {table.Time} >= $first AND {table.Time} < $end ORDER BY {table.Time}, rowid LIMIT $limit";
        (string, object?)[] parameters =
            [("$first", first), ("$end", day.AddDays(1).ToFileTimeUtc()), ("$limit", table.Batch)];

        using var transaction = _connection.BeginTransaction();
        var lines = archive ? ReadLines(_connection, table.Name, $"SELECT * {rows}", parameters, transaction) : default;
        using var delete = Command($"DELETE FROM {table.Name} WHERE rowid IN (SELECT rowid {rows})", transaction, parameters);
        var count = delete.ExecuteNonQuery();

        var text = DeletedText;
        if (archive)
        {
            try
            {
                _archive.Append(DateOnly.FromDateTime(day), lines.Span);
                text = ArchivedText;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Die Überwachung geht vor: ohne Archiv weiter, aber vermerkt.
                text = NotArchivedText;
            }
        }

        NoteLoss(
            text == ArchivedText ? GapKind.DataArchived : GapKind.DataDeleted, table.Source, text, count,
            DateTime.FromFileTimeUtc(first), Oldest(table, transaction) is { } next ? DateTime.FromFileTimeUtc(next) : null, transaction);
        transaction.Commit();
    }

    // Eine Zeile je Datensatz mit den Spaltennamen der Tabelle. Es sind genau die gespeicherten, bereits geschwärzten Werte.
    /// <param name="include">Nur Zeilen, für die dies wahr ist.</param>
    /// <param name="column">Schreibt eine Spalte selbst; bei falsch gilt die übliche Form.</param>
    internal static ReadOnlyMemory<byte> ReadLines(
        SqliteConnection connection,
        string table,
        string sql,
        (string, object?)[] parameters,
        SqliteTransaction? transaction = null,
        Func<SqliteDataReader, bool>? include = null,
        Func<Utf8JsonWriter, SqliteDataReader, int, bool>? column = null)
    {
        var lines = new MemoryStream();
        using (var json = new Utf8JsonWriter(lines, ArchiveJson))
        using (var command = Command(connection, sql, transaction, parameters))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                if (include?.Invoke(reader) == false)
                {
                    continue;
                }

                json.WriteStartObject();
                json.WriteString("table", table);
                for (var i = 0; i < reader.FieldCount; i++)
                {
                    if (column?.Invoke(json, reader, i) == true)
                    {
                        continue;
                    }

                    var name = reader.GetName(i);
                    switch (reader.GetValue(i))
                    {
                        // Nur eine laufende Nummer; Zeit 0 steht für „unbekannt“.
                        case long when name == "id":
                        case 0L when TimeColumns.Contains(name):
                            break;
                        case long time when TimeColumns.Contains(name):
                            json.WriteString(name, DateTime.FromFileTimeUtc(time));
                            break;
                        case long number:
                            json.WriteNumber(name, number);
                            break;
                        case string value:
                            json.WriteString(name, value);
                            break;
                        case byte[] data:
                            json.WriteBase64String(name, data);
                            break;
                    }
                }

                json.WriteEndObject();
                json.Flush();
                json.Reset();
                lines.WriteByte((byte)'\n');
            }
        }

        return lines.GetBuffer().AsMemory(0, (int)lines.Length);
    }

    private bool DeleteOldestArchive()
    {
        if (_archive.DeleteOldest() is not { } file)
        {
            return false;
        }

        return NoteLoss(GapKind.DataDeleted, GapSource.Process, ArchiveDeletedText, 1, file.StartUtc, file.EndUtc, null);
    }

    /// <summary>
    /// Vermerkt Verdrängtes als Lücke. Gleiches wird eine Stunde lang in einer Zeile gesammelt, sonst füllten bei
    /// Dauerlast die Vermerke selbst den Speicher.
    /// </summary>
    /// <param name="fromUtc">Beginn des betroffenen Zeitraums; fehlt er, gilt der Augenblick.</param>
    /// <returns>Immer wahr.</returns>
    private bool NoteLoss(
        GapKind kind, GapSource source, LocalText text, long count, DateTime? fromUtc, DateTime? toUtc, SqliteTransaction? transaction)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        (string, object?)[] parameters =
        [
            ("$time", (fromUtc ?? now).ToFileTimeUtc()),
            ("$kind", (int)kind),
            ("$count", count),
            ("$text", text.ToStorage()),
            ("$end", (toUtc ?? now).ToFileTimeUtc()),
            ("$source", (int)source),
        ];
        if (_notes.TryGetValue((kind, source, text), out var note) && now < note.Until)
        {
            using var update = Command(
                "UPDATE monitoring_gaps SET count = count + $count, time = MIN(time, $time), end_time = MAX(end_time, $end) WHERE id = $id AND kind = $kind AND source = $source AND text = $text",
                transaction, [.. parameters, ("$id", note.Id)]);
            if (update.ExecuteNonQuery() > 0)
            {
                return true;
            }
        }

        using var insert = Command(
            "INSERT INTO monitoring_gaps (time, kind, count, text, end_time, source) VALUES ($time, $kind, $count, $text, $end, $source) RETURNING id",
            transaction, parameters);
        _notes[(kind, source, text)] = ((long)insert.ExecuteScalar()!, now + NoteInterval);
        return true;
    }

    /// <summary>Eine Tabelle, deren Zeilen nach <paramref name="Time"/> altern.</summary>
    /// <param name="Batch">Zeilen je Schritt; klein, wo Zeilen durch Kommandozeilen sehr lang sein können.</param>
    private sealed record Aged(string Name, string Time, GapSource Source, int Batch = DeleteBatch);
}
