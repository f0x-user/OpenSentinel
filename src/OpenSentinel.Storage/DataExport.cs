using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Storage;

/// <summary>Auswahl eines Programms: Gleiches Programm heißt gleiche Kennung, also alle Versionen.</summary>
public sealed record ProgramSelection(string Path, Func<string, string> Key);

/// <param name="Report">Eine Warnung als Klartext in <paramref name="Culture"/>.</param>
public sealed record ExportRequest(
    string DataDirectory, CultureInfo Culture, string ProgramVersion, DateTime CreatedUtc, Func<Alert, string> Report)
{
    /// <summary>Ohne Auswahl wird alles exportiert.</summary>
    public ProgramSelection? Program { get; init; }

    /// <summary>Höchstzahl gemerkter Prozesse eines Programms; schützt den Speicher.</summary>
    internal int MaxProgramKeys { get; init; } = 200_000;
}

/// <summary>
/// Schreibt Datenbank und Archive als ZIP in einen Stream, während der Dienst weiterschreiben darf. Erst die Datenbank
/// in Abschnitten ohne lange Transaktion, dann die Archive: Was dazwischen verdrängt wird, kann doppelt vorkommen,
/// fehlt aber nicht. Die Namen in der ZIP stehen fest und stammen nie aus den Daten.
/// </summary>
public static class DataExport
{
    /// <summary>Ob es im Ordner etwas zu exportieren gibt. Legt nichts an.</summary>
    /// <exception cref="UnauthorizedAccessException">Der Ordner ist nicht lesbar.</exception>
    public static bool HasData(string directory) =>
        Directory.Exists(directory)
        // Die Suche meldet fehlende Rechte; File.Exists würde nur „nicht vorhanden“ sagen.
        && (Directory.GetFiles(directory, ProcessStore.FileName).Length > 0 || EventArchive.Files(directory).Count > 0);

    /// <param name="output">Beschreibbar und positionierbar; bleibt offen.</param>
    /// <exception cref="StorageException">Die Datenbank ist nicht lesbar oder stammt von einer neueren Version.</exception>
    public static void Write(Stream output, ExportRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(request);
        var path = Path.Combine(request.DataDirectory, ProcessStore.FileName);
        try
        {
            using var writer = new Writer(request, path, cancellationToken);
            writer.Write(output);
        }
        catch (Exception exception) when (exception is SqliteException or JsonException or FormatException or InvalidDataException)
        {
            throw new StorageException($"Datenbank „{path}“ kann nicht gelesen werden: {exception.Message}", exception);
        }
    }

    private sealed class Writer : IDisposable
    {
        private const int Batch = 1000;
        private const int AlertBatch = 100;
        private const int MaxLineBytes = 1024 * 1024;
        private const int MaxListedGaps = 200;
        private const string RowColumn = "export_row";

        // Reihenfolge der Dateien. From und To sind die Spalten des Zeitraums, Archive kennzeichnen die Arten,
        // die dort vorkommen können.
        private static readonly Kind[] Kinds =
        [
            new("processes", "created", "ended") { ByProcess = true, Archived = true },
            new("file_activity", "minute", "minute") { ByProcess = true, Archived = true },
            new("registry_activity", "minute", "minute") { ByProcess = true, Archived = true },
            new("connections", "first", "last") { ByProcess = true, Archived = true },
            new("dns_queries", "minute", "minute") { ByProcess = true, Archived = true },
            new("monitoring_gaps", "time", "end_time"),
            new("alerts", "first", "last"),
            new("configuration_changes", "time", "time") { FullOnly = true },
            new("packets", "time", "time") { FullOnly = true },
            new("packet_flows", "minute", "minute") { FullOnly = true },
        ];

        // Spalten mit LocalText: Das Original bleibt, daneben steht der lesbare Satz.
        private static readonly HashSet<(string, string)> Readable =
            [("monitoring_gaps", "text"), ("alerts", "title"), ("alerts", "reason"), ("processes", "inspection_note")];

        private static readonly JsonWriterOptions SummaryJson =
            new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, Indented = true };

        private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

        private readonly ExportRequest _request;
        private readonly CancellationToken _cancel;
        private readonly SqliteConnection? _connection;

        // Höchste Zeilennummer je vorhandener Tabelle beim Start: So endet der Export, auch wenn weitergeschrieben wird.
        private readonly Dictionary<string, long> _last = [];

        private readonly string? _programKey;
        private readonly HashSet<(long Process, long Created)> _processes = [];
        private readonly Dictionary<string, Tally> _tallies = [];
        private readonly List<(DateTime Time, DateTime? End, string Text)> _gaps = [];
        private readonly List<(string Name, string Problem)> _archiveProblems = [];
        private long _gapCount;
        private long _unassigned;
        private long _invalidLines;
        private bool _keysTruncated;

        public Writer(ExportRequest request, string database, CancellationToken cancel)
        {
            _request = request;
            _cancel = cancel;
            _programKey = request.Program is { } program ? program.Key(program.Path) : null;
            foreach (var kind in Kinds)
            {
                if (!kind.FullOnly || request.Program is null)
                {
                    _tallies.Add(kind.Table, new Tally());
                }
            }

            if (!File.Exists(database))
            {
                return;
            }

            _connection = new SqliteConnection(
                new SqliteConnectionStringBuilder { DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            try
            {
                _connection.Open();
                var version = Scalar("PRAGMA user_version") ?? 0;
                if (version > ProcessStore.SchemaVersion)
                {
                    throw new StorageException(
                        $"Datenbank „{database}“ stammt von einer neueren Version (Schema {version}, unterstützt wird {ProcessStore.SchemaVersion}).");
                }

                foreach (var kind in Kinds)
                {
                    // Ältere Schemata kennen nicht jede Tabelle.
                    if (Scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $name", ("$name", kind.Table)) is not null)
                    {
                        _last[kind.Table] = Scalar($"SELECT MAX(rowid) FROM {kind.Table}") ?? 0;
                    }
                }
            }
            catch
            {
                _connection.Dispose();
                throw;
            }
        }

        public void Dispose() => _connection?.Dispose();

        public void Write(Stream output)
        {
            if (_programKey is not null)
            {
                CollectProcesses();
            }

            using var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true);
            foreach (var kind in Kinds.Where(kind => _tallies.ContainsKey(kind.Table)))
            {
                using var entry = zip.CreateEntry($"{kind.Table}.jsonl").Open();
                if (kind.Table == "alerts")
                {
                    WriteAlerts(entry, kind);
                }
                else
                {
                    WriteTable(entry, kind);
                }
            }

            using (var text = new StreamWriter(zip.CreateEntry("alerts.txt").Open(), Utf8))
            {
                foreach (var (_, _, alerts) in AlertBatches())
                {
                    foreach (var alert in alerts)
                    {
                        text.Write(Texts.Format(_request.Culture, "report.id", alert.Id));
                        text.Write('\n');
                        text.Write(_request.Report(alert));
                        text.Write('\n');
                    }
                }
            }

            WriteArchives(zip);
            using (var text = new StreamWriter(zip.CreateEntry("summary.txt").Open(), Utf8))
            {
                WriteSummary(text);
            }

            using (var entry = zip.CreateEntry("summary.json").Open())
            {
                WriteSummary(entry);
            }
        }

        private void CollectProcesses()
        {
            var last = _last.GetValueOrDefault("processes");
            var after = 0L;
            while (after < last)
            {
                _cancel.ThrowIfCancellationRequested();
                using var command = ProcessStore.Command(
                    _connection!,
                    "SELECT rowid, pid, created, image_path FROM processes WHERE rowid > $after AND rowid <= $last ORDER BY rowid LIMIT $limit",
                    null,
                    ("$after", after), ("$last", last), ("$limit", Batch));
                using var reader = command.ExecuteReader();
                var read = 0;
                for (; reader.Read(); read++)
                {
                    after = reader.GetInt64(0);
                    Remember(reader.GetInt64(1), reader.GetInt64(2), ProcessStore.Text(reader, 3));
                }

                if (read < Batch)
                {
                    break;
                }
            }

            foreach (var file in EventArchive.Files(_request.DataDirectory))
            {
                // Probleme mit der Datei werden erst beim Übernehmen vermerkt.
                foreach (var line in Lines(file, problems: null))
                {
                    if (Parse(line) is { Table: "processes" } row)
                    {
                        Remember(row.Process, row.Created, row.ImagePath);
                    }
                }
            }
        }

        private void Remember(long process, long created, string? image)
        {
            if (image is null || !IsProgram(image) || _processes.Contains((process, created)))
            {
                return;
            }

            if (_processes.Count < _request.MaxProgramKeys)
            {
                _processes.Add((process, created));
            }
            else
            {
                _keysTruncated = true;
            }
        }

        private bool IsProgram(string path) => _request.Program!.Key(path) == _programKey;

        private void WriteTable(Stream entry, Kind kind)
        {
            var last = _last.GetValueOrDefault(kind.Table);
            var tally = _tallies[kind.Table];
            var after = 0L;
            while (after < last)
            {
                _cancel.ThrowIfCancellationRequested();
                var read = 0;
                // Der Abschnitt wird ganz gelesen, bevor er geschrieben wird: So bleibt keine Abfrage offen.
                var lines = ProcessStore.ReadLines(
                    _connection!,
                    kind.Table,
                    $"SELECT rowid AS {RowColumn}, * FROM {kind.Table} WHERE rowid > $after AND rowid <= $last ORDER BY rowid LIMIT $limit",
                    [("$after", after), ("$last", last), ("$limit", Batch)],
                    include: reader =>
                    {
                        after = reader.GetInt64(0);
                        read++;
                        if (!Selected(kind, reader))
                        {
                            return false;
                        }

                        Count(tally, kind, reader);
                        return true;
                    },
                    column: (json, reader, i) => i == 0 || WriteReadable(json, reader, i, kind.Table));
                entry.Write(lines.Span);
                if (read < Batch)
                {
                    break;
                }
            }
        }

        private bool Selected(Kind kind, SqliteDataReader reader)
        {
            if (!kind.ByProcess)
            {
                return true;
            }

            var created = Number(reader, "created") ?? 0;
            var isProcess = kind.Table == "processes";
            // 0 steht für „kein Prozess bekannt“.
            if (created == 0 && !isProcess)
            {
                _unassigned++;
            }

            return _programKey is null
                || ((created != 0 || isProcess) && _processes.Contains((Number(reader, "pid") ?? -1, created)));
        }

        private void Count(Tally tally, Kind kind, SqliteDataReader reader)
        {
            tally.Database++;
            var from = Time(Number(reader, kind.From));
            var to = Time(Number(reader, kind.To)) ?? from;
            tally.Add(from, to);
            if (kind.Table == "monitoring_gaps")
            {
                _gapCount++;
                if (_gaps.Count < MaxListedGaps && from is { } start && Column(reader, "text") is var column and >= 0)
                {
                    _gaps.Add((start, Time(Number(reader, kind.To)), Render(reader.GetString(column))));
                }
            }
        }

        private bool WriteReadable(Utf8JsonWriter json, SqliteDataReader reader, int i, string table)
        {
            var name = reader.GetName(i);
            if (!Readable.Contains((table, name)) || reader.IsDBNull(i))
            {
                return false;
            }

            var stored = reader.GetString(i);
            json.WriteString(name, stored);
            json.WriteString(name + "_readable", Render(stored));
            return true;
        }

        private string Render(string stored) => DisplayText.Clean(LocalText.FromStorage(stored).Render(_request.Culture));

        private void WriteAlerts(Stream entry, Kind kind)
        {
            var tally = _tallies[kind.Table];
            foreach (var (after, last, alerts) in AlertBatches())
            {
                var selected = alerts.Select(alert => alert.Id).ToHashSet();
                var lines = ProcessStore.ReadLines(
                    _connection!,
                    kind.Table,
                    "SELECT * FROM alerts WHERE rowid > $after AND rowid <= $last ORDER BY rowid",
                    [("$after", after), ("$last", last)],
                    include: reader =>
                    {
                        if (!selected.Contains(Guid.Parse(reader.GetString(reader.GetOrdinal("id")))))
                        {
                            return false;
                        }

                        Count(tally, kind, reader);
                        return true;
                    },
                    column: (json, reader, i) =>
                    {
                        if (reader.GetName(i) != "details")
                        {
                            return WriteReadable(json, reader, i, kind.Table);
                        }

                        // Die Zeitleiste liegt komprimiert in der Datenbank; im Export steht sie als JSON.
                        using var details = JsonDocument.Parse(ProcessStore.DetailsJson(reader.GetValue(i)));
                        json.WritePropertyName("details");
                        details.RootElement.WriteTo(json);
                        return true;
                    });
                entry.Write(lines.Span);
            }
        }

        // Die zur Auswahl passenden Warnungen, in Abschnitten der Zeilennummern.
        private IEnumerable<(long After, long Last, IEnumerable<Alert> Alerts)> AlertBatches()
        {
            var end = _last.GetValueOrDefault("alerts");
            var after = 0L;
            while (after < end
                && Scalar(
                    "SELECT MAX(rowid) FROM (SELECT rowid FROM alerts WHERE rowid > $after AND rowid <= $last ORDER BY rowid LIMIT $limit)",
                    ("$after", after), ("$last", end), ("$limit", AlertBatch)) is { } last)
            {
                _cancel.ThrowIfCancellationRequested();
                var alerts = ProcessStore.ReadAlerts(
                    _connection!, "WHERE rowid > $after AND rowid <= $last", ("$after", after), ("$last", last));
                yield return (after, last, alerts.Where(Matches));
                after = last;
            }
        }

        private bool Matches(Alert alert) =>
            _programKey is null
            || IsProgram(alert.Program)
            || Contains(alert.Process.ProcessId, alert.Process.CreatedUtc)
            || alert.Steps.Any(step =>
                IsProgram(step.Program) || (step.Process is { } key && Contains(key.ProcessId, key.CreatedUtc)));

        private bool Contains(int process, DateTime createdUtc) => _processes.Contains((process, createdUtc.ToFileTimeUtc()));

        private void WriteArchives(ZipArchive zip)
        {
            // Erst jetzt aufgelistet: Was während des Lesens der Datenbank verdrängt wurde, ist damit dabei.
            foreach (var file in EventArchive.Files(_request.DataDirectory))
            {
                Stream? entry = null;
                try
                {
                    foreach (var line in Lines(file, _archiveProblems))
                    {
                        if (Parse(line) is not { } row)
                        {
                            _invalidLines++;
                            continue;
                        }

                        if (row.Created == 0 && row.Table != "processes")
                        {
                            _unassigned++;
                        }

                        if (_programKey is not null
                            && !((row.Created != 0 || row.Table == "processes") && _processes.Contains((row.Process, row.Created))))
                        {
                            continue;
                        }

                        // Erst bei der ersten Zeile angelegt, damit keine leeren Einträge entstehen.
                        entry ??= zip.CreateEntry($"archive/{Name(file)}.jsonl").Open();
                        entry.Write(line.Span);
                        entry.WriteByte((byte)'\n');
                        var tally = _tallies[row.Table];
                        tally.Archive++;
                        tally.Add(row.From, row.To ?? row.From);
                    }
                }
                finally
                {
                    entry?.Dispose();
                }
            }
        }

        private static string Name(ArchiveFile file) =>
            string.Create(CultureInfo.InvariantCulture, $"{file.Day:yyyy-MM-dd}-{file.Number:D6}");

        // Zeilen ohne Zeilenende, jeweils nur bis zur nächsten gültig; eine überlange Zeile kommt leer. Der Speicher
        // ist durch den Puffer begrenzt, auch bei einem großen oder manipulierten Archiv.
        private IEnumerable<ReadOnlyMemory<byte>> Lines(ArchiveFile file, List<(string, string)>? problems)
        {
            var name = $"archive-{Name(file)}.jsonl.gz";
            FileStream source;
            try
            {
                source = new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                problems?.Add((name, exception is FileNotFoundException or DirectoryNotFoundException ? "missing" : "unreadable"));
                yield break;
            }

            using var gzip = new GZipStream(source, CompressionMode.Decompress);
            var buffer = new byte[MaxLineBytes];
            var used = 0;
            var overlong = false;
            var complete = source.Length > 0;
            while (true)
            {
                _cancel.ThrowIfCancellationRequested();
                int count;
                try
                {
                    count = gzip.Read(buffer, used, buffer.Length - used);
                }
                // Ein abgebrochener gzip-Abschnitt wird nur mit der strengen Prüfung der Laufzeit gemeldet
                // (System.IO.Compression.UseStrictValidation in den ausführbaren Projekten).
                catch (Exception exception) when (exception is InvalidDataException or IOException)
                {
                    complete = false;
                    break;
                }

                if (count == 0)
                {
                    break;
                }

                used += count;
                var start = 0;
                while (Array.IndexOf(buffer, (byte)'\n', start, used - start) is var end and >= 0)
                {
                    yield return overlong ? default : buffer.AsMemory(start, end - start);
                    overlong = false;
                    start = end + 1;
                }

                used -= start;
                buffer.AsSpan(start, used).CopyTo(buffer);
                if (used == buffer.Length)
                {
                    overlong = true;
                    used = 0;
                }
            }

            // Jede Zeile endet mit einem Zeilenende; ein Rest ist abgeschnitten.
            if (!complete || used > 0 || overlong)
            {
                problems?.Add((name, "incomplete"));
            }
        }

        private static ArchiveRow? Parse(ReadOnlyMemory<byte> line)
        {
            try
            {
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object
                    || !root.TryGetProperty("table", out var table)
                    || Array.Find(Kinds, kind => kind.Archived && table.ValueEquals(kind.Table)) is not { } kind)
                {
                    return null;
                }

                var from = Date(root, kind.From);
                return new ArchiveRow(
                    kind.Table,
                    root.TryGetProperty("pid", out var pid) && pid.TryGetInt64(out var process) ? process : -1,
                    Date(root, "created") is { Year: >= 1601 } created ? created.ToFileTimeUtc() : 0,
                    root.TryGetProperty("image_path", out var image) && image.ValueKind == JsonValueKind.String ? image.GetString() : null,
                    from,
                    Date(root, kind.To));
            }
            // InvalidOperationException: falscher Typ eines Felds oder ungültige Zeichen darin.
            catch (Exception exception) when (exception is JsonException or InvalidOperationException)
            {
                return null;
            }

            static DateTime? Date(JsonElement row, string name) =>
                row.TryGetProperty(name, out var value) && value.TryGetDateTime(out var time) ? time.ToUniversalTime() : null;
        }

        private void WriteSummary(TextWriter text)
        {
            void Line(string id, params object[] arguments)
            {
                text.Write(Texts.Format(_request.Culture, id, arguments));
                text.Write('\n');
            }

            Line("export.title");
            Line("export.created", Iso(_request.CreatedUtc));
            Line("export.version", _request.ProgramVersion);
            if (_request.Program is { } program)
            {
                Line("export.program", DisplayText.Clean(program.Path));
            }
            else
            {
                Line("export.all");
            }

            text.Write('\n');
            foreach (var (table, tally) in _tallies)
            {
                Line("export.kind", table + ".jsonl", tally.Database, tally.Archive);
                if (tally.From is { } from && tally.To is { } to)
                {
                    Line("export.range", Iso(from), Iso(to));
                }
            }

            text.Write('\n');
            Line("export.gaps", _gapCount);
            foreach (var (time, end, gap) in _gaps)
            {
                text.Write($"- {Iso(time)}{(end is { } until ? " – " + Iso(until) : "")}: {gap}\n");
            }

            if (_gapCount > _gaps.Count)
            {
                Line("export.gapsShown", _gaps.Count);
            }

            text.Write('\n');
            foreach (var note in Notes())
            {
                text.Write(note);
                text.Write('\n');
            }
        }

        private List<string> Notes()
        {
            var culture = _request.Culture;
            List<string> notes = [];
            void Add(string id, params object[] arguments) => notes.Add(Texts.Format(culture, id, arguments));

            if (_programKey is not null)
            {
                Add("export.gapsAll");
                Add("export.noPackets");
                Add("export.unassignedOmitted", _unassigned);
                if (_keysTruncated)
                {
                    Add("export.truncated", _request.MaxProgramKeys);
                }
            }
            else
            {
                Add("export.unassigned", _unassigned);
            }

            if (_invalidLines > 0)
            {
                Add("export.invalidLines", _invalidLines);
            }

            foreach (var (name, problem) in _archiveProblems)
            {
                Add(problem switch
                {
                    "missing" => "export.archiveMissing",
                    "unreadable" => "export.archiveUnreadable",
                    _ => "export.archiveIncomplete",
                }, name);
            }

            Add("export.duplicates");
            Add("export.confidential");
            return notes;
        }

        private void WriteSummary(Stream entry)
        {
            using var json = new Utf8JsonWriter(entry, SummaryJson);
            json.WriteStartObject();
            json.WriteString("created", _request.CreatedUtc);
            json.WriteString("version", _request.ProgramVersion);
            json.WriteString("selection", _programKey is null ? "all" : "program");
            if (_request.Program is { } program)
            {
                json.WriteString("program", program.Path);
                json.WriteBoolean("processesTruncated", _keysTruncated);
            }

            json.WriteStartArray("kinds");
            foreach (var (table, tally) in _tallies)
            {
                json.WriteStartObject();
                json.WriteString("file", table + ".jsonl");
                json.WriteNumber("database", tally.Database);
                json.WriteNumber("archive", tally.Archive);
                if (tally.From is { } from && tally.To is { } to)
                {
                    json.WriteString("from", from);
                    json.WriteString("to", to);
                }

                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteNumber("gapCount", _gapCount);
            json.WriteStartArray("gaps");
            foreach (var (time, end, text) in _gaps)
            {
                json.WriteStartObject();
                json.WriteString("time", time);
                if (end is { } until)
                {
                    json.WriteString("end", until);
                }

                json.WriteString("text", text);
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteNumber("rowsWithoutProcess", _unassigned);
            json.WriteNumber("invalidArchiveLines", _invalidLines);
            json.WriteStartArray("archiveProblems");
            foreach (var (name, problem) in _archiveProblems)
            {
                json.WriteStartObject();
                json.WriteString("name", name);
                json.WriteString("problem", problem);
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteStartArray("notes");
            foreach (var note in Notes())
            {
                json.WriteStringValue(note);
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        private static string Iso(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

        private static DateTime? Time(long? stored) => stored is null or 0 ? null : DateTime.FromFileTimeUtc(stored.Value);

        private static int Column(SqliteDataReader reader, string name)
        {
            for (var i = 0; i < reader.FieldCount; i++)
            {
                if (reader.GetName(i) == name)
                {
                    return i;
                }
            }

            return -1;
        }

        private static long? Number(SqliteDataReader reader, string name) =>
            Column(reader, name) is var i and >= 0 && !reader.IsDBNull(i) ? reader.GetInt64(i) : null;

        private long? Scalar(string sql, params (string Name, object? Value)[] parameters)
        {
            using var command = ProcessStore.Command(_connection!, sql, null, parameters);
            return command.ExecuteScalar() is long value ? value : null;
        }

        /// <param name="From">Spalte des Beginns; fehlt sie, zählt die Zeile nicht zum Zeitraum.</param>
        private sealed record Kind(string Table, string From, string To)
        {
            public bool ByProcess { get; init; }

            public bool Archived { get; init; }

            public bool FullOnly { get; init; }
        }

        private sealed record ArchiveRow(string Table, long Process, long Created, string? ImagePath, DateTime? From, DateTime? To);

        private sealed class Tally
        {
            public long Database { get; set; }

            public long Archive { get; set; }

            public DateTime? From { get; private set; }

            public DateTime? To { get; private set; }

            public void Add(DateTime? from, DateTime? to)
            {
                if (from is { } start && (From is null || start < From))
                {
                    From = start;
                }

                if (to is { } end && (To is null || end > To))
                {
                    To = end;
                }
            }
        }
    }
}
