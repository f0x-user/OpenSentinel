using System.Diagnostics;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using SQLitePCL;

namespace OpenSentinel.Storage;

/// <summary>SQLite-Ablage der Prozesse, Aktivitäten und Überwachungslücken. Genau ein Schreiber, nicht threadsicher.</summary>
public sealed partial class ProcessStore : IDisposable
{
    public const string FileName = "opensentinel.db";
    internal const string LockFileName = "opensentinel.lock";
    internal const int SchemaVersion = 9;

    // Archive bekommen höchstens diesen Anteil der Größengrenze, eine Datei höchstens ein Fünftel davon.
    private const int ArchiveShare = 4;
    private const int MinArchiveFiles = 5;

    private readonly FileStream _lock;
    private readonly SqliteConnection _connection;
    private readonly string _path;
    private readonly long _maxBytes;
    private readonly TimeSpan _retention;
    private readonly TimeSpan _packetRetention;
    private readonly int _maxPacketRows;
    private readonly TimeProvider _time;

    public ProcessStore(string directory, StorageOptions options, TimeProvider time)
        : this(directory, options.MaxTotalSizeMB * 1024L * 1024L, options.RetentionDays, time,
            options.PacketCaptureRetentionHours, maxArchiveFileBytes: options.MaxLogFileSizeMB * 1024L * 1024L)
    {
    }

    internal ProcessStore(
        string directory,
        long maxBytes,
        int retentionDays,
        TimeProvider time,
        int packetRetentionHours = 24,
        int maxPacketRows = MaxPacketRows,
        long maxArchiveFileBytes = 50 * 1024 * 1024)
    {
        _packetRetention = TimeSpan.FromHours(packetRetentionHours);
        _maxPacketRows = maxPacketRows;
        _path = Path.Combine(directory, FileName);
        _maxBytes = maxBytes;
        _retention = TimeSpan.FromDays(retentionDays);
        _time = time;
        _maxArchiveBytes = maxBytes / ArchiveShare;
        _lock = Lock(directory);
        _archive = new EventArchive(directory, Math.Min(maxArchiveFileBytes, _maxArchiveBytes / MinArchiveFiles));
        // Ohne Verbindungspool wird die Datei beim Freigeben wirklich geschlossen.
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = _path, Pooling = false }.ToString());
        try
        {
            _connection.Open();
            Initialize();
            Maintain(TimeSpan.Zero);
        }
        catch (SqliteException exception)
        {
            _connection.Dispose();
            _lock.Dispose();
            throw new StorageException(
                $"Datenbank „{_path}“ kann nicht verwendet werden, sie wird nicht verändert oder gelöscht: {exception.Message}",
                exception);
        }
        catch
        {
            _connection.Dispose();
            _lock.Dispose();
            throw;
        }
    }

    /// <summary>Ob der Fehler bedeutet, dass die Datenbank selbst beschädigt ist, nicht nur gerade unbenutzbar.</summary>
    public static bool IsDamage(Exception exception) =>
        (exception as SqliteException ?? exception.InnerException as SqliteException)
            is { SqliteErrorCode: raw.SQLITE_CORRUPT or raw.SQLITE_NOTADB };

    /// <summary>Stellt eine beschädigte Datenbank im selben Ordner beiseite. Sie darf nicht geöffnet sein.</summary>
    /// <exception cref="StorageException">Nicht möglich, etwa weil gerade jemand liest.</exception>
    public static void SetAside(string directory)
    {
        try
        {
            using (Lock(directory))
            {
                StorageFiles.SetAside(Path.Combine(directory, FileName));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new StorageException($"Die beschädigte Datenbank lässt sich nicht beiseitestellen: {exception.Message}", exception);
        }
    }

    /// <summary>
    /// Speichert alles oder nichts. Danach folgt ein Schritt der Bereinigung; scheitert er, steht der Grund in
    /// <see cref="MaintenanceError"/>.
    /// </summary>
    /// <exception cref="SqliteException">
    /// Bei einer beschädigten Datenbank (<see cref="IsDamage"/>) auch dann, wenn nur die Bereinigung darauf stieß.
    /// </exception>
    public void Save(
        IReadOnlyCollection<ProcessInfo> processes,
        IReadOnlyCollection<MonitoringGap> gaps,
        IReadOnlyCollection<FileActivity>? files = null,
        IReadOnlyCollection<RegistryActivity>? registry = null,
        IReadOnlyCollection<NetworkConnection>? connections = null,
        IReadOnlyCollection<DnsQuery>? dns = null,
        IReadOnlyCollection<PacketRecord>? packets = null,
        IReadOnlyCollection<PacketFlow>? packetFlows = null,
        IReadOnlyCollection<Alert>? alerts = null,
        IReadOnlyCollection<BaselineEntry>? baseline = null)
    {
        ArgumentNullException.ThrowIfNull(processes);
        ArgumentNullException.ThrowIfNull(gaps);

        var watch = Stopwatch.StartNew();
        using (var transaction = _connection.BeginTransaction())
        {
            var committed = false;
            try
            {
                SaveProcesses(processes, transaction);
                foreach (var gap in gaps)
                {
                    using var command = Command(
                        "INSERT INTO monitoring_gaps (time, kind, count, text, end_time, source) VALUES ($time, $kind, $count, $text, $end, $source)",
                        transaction,
                        ("$time", gap.TimeUtc.ToFileTimeUtc()),
                        ("$kind", (int)gap.Kind),
                        ("$count", gap.Count),
                        ("$text", gap.Text.ToStorage()),
                        ("$end", gap.EndUtc?.ToFileTimeUtc()),
                        ("$source", (int)gap.Source));
                    command.ExecuteNonQuery();
                }

                SaveActivities(files ?? [], registry ?? [], transaction);
                SaveNetwork(connections ?? [], dns ?? [], transaction);
                SavePackets(packets ?? [], packetFlows ?? [], transaction);
                SaveAlerts(alerts ?? [], baseline ?? [], transaction);
                transaction.Commit();
                committed = true;
            }
            finally
            {
                if (!committed)
                {
                    _files?.Forget();
                    _registry?.Forget();
                }
            }
        }

        Maintain(watch.Elapsed);
    }

    /// <summary>Schließt Datensätze ohne Ende, deren Prozess nicht mehr läuft. Der Exitcode bleibt unbekannt.</summary>
    public int CloseOpenExcept(IEnumerable<ProcessKey> running, DateTime endedUtc)
    {
        var keep = running.Select(key => (key.ProcessId, key.CreatedUtc.ToFileTimeUtc())).ToHashSet();
        var close = new List<(int ProcessId, long Created)>();
        using (var select = Command("SELECT pid, created FROM processes WHERE ended IS NULL"))
        using (var reader = select.ExecuteReader())
        {
            while (reader.Read())
            {
                var key = (reader.GetInt32(0), reader.GetInt64(1));
                if (!keep.Contains(key))
                {
                    close.Add(key);
                }
            }
        }

        using var transaction = _connection.BeginTransaction();
        foreach (var (processId, created) in close)
        {
            using var update = Command(
                "UPDATE processes SET ended = $ended WHERE pid = $pid AND created = $created",
                transaction,
                ("$ended", endedUtc.ToFileTimeUtc()),
                ("$pid", processId),
                ("$created", created));
            update.ExecuteNonQuery();
        }

        transaction.Commit();
        return close.Count;
    }

    public IReadOnlyList<ProcessInfo> ReadProcesses()
    {
        return ReadProcesses(_connection, "ORDER BY created, pid");
    }

    internal static List<ProcessInfo> ReadProcesses(
        SqliteConnection connection, string filter, params (string Name, object? Value)[] parameters)
    {
        using var command = Command(connection, $"""
            SELECT pid, created, sequence, parent_pid, parent_created, parent_key_pid, attribution, session_id, is_elevated,
                   image_path, command_line, ended, exit_code, sha256, signature_status, signer, inspection_note, image_confirmed
            FROM processes {filter}
            """, null, parameters);
        using var reader = command.ExecuteReader();
        var result = new List<ProcessInfo>();
        while (reader.Read())
        {
            result.Add(new ProcessInfo
            {
                Key = new ProcessKey(reader.GetInt32(0), DateTime.FromFileTimeUtc(reader.GetInt64(1))),
                SequenceNumber = reader.IsDBNull(2) ? null : unchecked((ulong)reader.GetInt64(2)),
                ParentProcessId = reader.IsDBNull(3) ? null : reader.GetInt32(3),
                ParentKey = reader.IsDBNull(4) ? null : new ProcessKey(reader.GetInt32(5), DateTime.FromFileTimeUtc(reader.GetInt64(4))),
                ParentAttribution = (AttributionQuality)reader.GetInt32(6),
                SessionId = reader.IsDBNull(7) ? null : reader.GetInt32(7),
                IsElevated = reader.IsDBNull(8) ? null : reader.GetBoolean(8),
                ImagePath = Text(reader, 9),
                CommandLine = Text(reader, 10),
                EndedUtc = reader.IsDBNull(11) ? null : DateTime.FromFileTimeUtc(reader.GetInt64(11)),
                ExitCode = reader.IsDBNull(12) ? null : reader.GetInt32(12),
                Inspection = reader.IsDBNull(14)
                    ? null
                    : new FileInspection(
                        Text(reader, 13),
                        (SignatureStatus)reader.GetInt32(14),
                        Text(reader, 15),
                        Text(reader, 16) is { } note ? LocalText.FromStorage(note) : null,
                        !reader.IsDBNull(17) && reader.GetBoolean(17)),
            });
        }

        return result;
    }

    public IReadOnlyList<MonitoringGap> ReadGaps()
    {
        using var command = Command("SELECT time, kind, count, text, end_time, source FROM monitoring_gaps ORDER BY time, id");
        using var reader = command.ExecuteReader();
        var result = new List<MonitoringGap>();
        while (reader.Read())
        {
            result.Add(new MonitoringGap(
                DateTime.FromFileTimeUtc(reader.GetInt64(0)),
                (GapKind)reader.GetInt32(1),
                reader.GetInt64(2),
                LocalText.FromStorage(reader.GetString(3)),
                reader.IsDBNull(4) ? null : DateTime.FromFileTimeUtc(reader.GetInt64(4)),
                (GapSource)reader.GetInt32(5)));
        }

        return result;
    }

    public void Dispose()
    {
        _files?.Dispose();
        _registry?.Dispose();
        _connectionUpsert?.Dispose();
        _dnsUpsert?.Dispose();
        _packetInsert?.Dispose();
        _flowUpsert?.Dispose();
        _connection.Dispose();
        _lock.Dispose();
    }

    // Zwei Dienste mit denselben Daten würden sich auch gegenseitig die ETW-Sitzungen beenden. Windows gibt die Sperre
    // nach einem harten Abbruch selbst frei; der Ordner schützt sie vor anderen Konten.
    private static FileStream Lock(string directory)
    {
        try
        {
            return new FileStream(
                Path.Combine(directory, LockFileName), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new StorageException($"Der Datenordner ist nicht verwendbar oder gehört schon zu einem laufenden Dienst: {exception.Message}", exception);
        }
    }

    private void Initialize()
    {
        // Zuerst nur lesen: Eine Datei mit neuerem Schema darf nicht verändert werden.
        var version = Scalar("PRAGMA user_version");
        if (version > SchemaVersion)
        {
            throw new StorageException(
                $"Datenbank „{_path}“ stammt von einer neueren Version (Schema {version}, unterstützt wird {SchemaVersion}). Sie wird nicht verändert.");
        }

        // auto_vacuum wirkt nur, solange noch keine Tabelle existiert.
        if (version == 0)
        {
            Execute("PRAGMA auto_vacuum = INCREMENTAL");
        }

        Execute("PRAGMA journal_mode = WAL");
        Execute("PRAGMA synchronous = NORMAL");
        Execute("PRAGMA cache_size = -16384");
        // Sonst behält das Schreibprotokoll nach einer Spitze seine Größe.
        Execute("PRAGMA journal_size_limit = 8388608");
        // Betrifft nur das Leeren des Schreibprotokolls, denn es gibt keinen zweiten Schreiber.
        Execute("PRAGMA busy_timeout = 300");
        if (version == SchemaVersion)
        {
            return;
        }

        // Anlegen und Umstellen in einer Transaktion: Nach einem Abbruch bleibt der alte Stand.
        using var transaction = _connection.BeginTransaction();
        if (version == 0)
        {
            CreateSchema1(transaction);
        }

        if (version < 2)
        {
            MigrateToSchema2(transaction);
        }

        if (version < 3)
        {
            MigrateToSchema3(transaction);
        }

        if (version < 4)
        {
            MigrateToSchema4(transaction);
        }

        if (version < 5)
        {
            MigrateToSchema5(transaction);
        }

        if (version < 6)
        {
            MigrateToSchema6(transaction);
        }

        if (version < 7)
        {
            MigrateToSchema7(transaction);
        }

        if (version < 8)
        {
            MigrateToSchema8(transaction);
        }

        MigrateToSchema9(transaction);
        transaction.Commit();
    }

    // Schema 8 ändert keine Spalte: Titel, Begründung, Lücken, Prüfvermerke und Einzelheiten enthalten seither
    // Kennung und Werte (LocalText). Ältere Sätze bleiben stehen und werden unverändert gezeigt; ein älterer Dienst
    // darf die neue Form nicht lesen.
    private void MigrateToSchema8(SqliteTransaction transaction)
    {
        using var command = Command("PRAGMA user_version = 8", transaction);
        command.ExecuteNonQuery();
    }

    // Schema 9 ändert keine Spalte: Der Lernstand enthält seither Merkmale je Programm (neue Arten), die ein
    // älterer Dienst nicht lesen darf.
    private void MigrateToSchema9(SqliteTransaction transaction)
    {
        using var command = Command("PRAGMA user_version = 9", transaction);
        command.ExecuteNonQuery();
    }

    private void CreateSchema1(SqliteTransaction transaction)
    {
        using var command = Command(
            """
            CREATE TABLE processes (
                pid INTEGER NOT NULL,
                created INTEGER NOT NULL,
                sequence INTEGER,
                parent_pid INTEGER,
                parent_created INTEGER,
                parent_key_pid INTEGER,
                attribution INTEGER NOT NULL,
                session_id INTEGER,
                is_elevated INTEGER,
                image_path TEXT,
                command_line TEXT,
                ended INTEGER,
                exit_code INTEGER,
                sha256 TEXT,
                signature_status INTEGER,
                signer TEXT,
                inspection_note TEXT,
                PRIMARY KEY (pid, created)
            );
            CREATE INDEX processes_ended ON processes (ended);
            CREATE TABLE monitoring_gaps (
                id INTEGER PRIMARY KEY,
                time INTEGER NOT NULL,
                kind INTEGER NOT NULL,
                count INTEGER NOT NULL,
                text TEXT NOT NULL,
                end_time INTEGER
            );
            """,
            transaction);
        command.ExecuteNonQuery();
    }

    // Bekannte Angaben werden nicht durch fehlende überschrieben. Ende und Exitcode folgen immer dem neuen Stand.
    private void SaveProcesses(IReadOnlyCollection<ProcessInfo> processes, SqliteTransaction transaction)
    {
        foreach (var process in processes)
        {
            using var command = Command(
                """
                INSERT INTO processes (pid, created, sequence, parent_pid, parent_created, parent_key_pid, attribution, session_id,
                    is_elevated, image_path, command_line, ended, exit_code, sha256, signature_status, signer, inspection_note, image_confirmed)
                VALUES ($pid, $created, $sequence, $parentPid, $parentCreated, $parentKeyPid, $attribution, $session,
                    $elevated, $image, $commandLine, $ended, $exitCode, $sha256, $status, $signer, $note, $confirmed)
                ON CONFLICT (pid, created) DO UPDATE SET
                    sequence = COALESCE(excluded.sequence, sequence),
                    parent_pid = COALESCE(excluded.parent_pid, parent_pid),
                    parent_created = COALESCE(excluded.parent_created, parent_created),
                    parent_key_pid = COALESCE(excluded.parent_key_pid, parent_key_pid),
                    attribution = CASE WHEN excluded.parent_created IS NULL THEN attribution ELSE excluded.attribution END,
                    session_id = COALESCE(excluded.session_id, session_id),
                    is_elevated = COALESCE(excluded.is_elevated, is_elevated),
                    image_path = COALESCE(excluded.image_path, image_path),
                    command_line = COALESCE(excluded.command_line, command_line),
                    ended = excluded.ended,
                    exit_code = excluded.exit_code,
                    sha256 = CASE WHEN excluded.signature_status IS NULL THEN sha256 ELSE excluded.sha256 END,
                    signer = CASE WHEN excluded.signature_status IS NULL THEN signer ELSE excluded.signer END,
                    inspection_note = CASE WHEN excluded.signature_status IS NULL THEN inspection_note ELSE excluded.inspection_note END,
                    image_confirmed = CASE WHEN excluded.signature_status IS NULL THEN image_confirmed ELSE excluded.image_confirmed END,
                    signature_status = COALESCE(excluded.signature_status, signature_status)
                """,
                transaction,
                ("$pid", process.Key.ProcessId),
                ("$created", process.Key.CreatedUtc.ToFileTimeUtc()),
                ("$sequence", process.SequenceNumber is { } sequence ? unchecked((long)sequence) : null),
                ("$parentPid", process.ParentProcessId),
                ("$parentCreated", process.ParentKey?.CreatedUtc.ToFileTimeUtc()),
                ("$parentKeyPid", process.ParentKey?.ProcessId),
                ("$attribution", (int)process.ParentAttribution),
                ("$session", process.SessionId),
                ("$elevated", process.IsElevated),
                ("$image", process.ImagePath),
                ("$commandLine", process.CommandLine),
                ("$ended", process.EndedUtc?.ToFileTimeUtc()),
                ("$exitCode", process.ExitCode),
                ("$sha256", process.Inspection?.Sha256),
                ("$status", (int?)process.Inspection?.SignatureStatus),
                ("$signer", process.Inspection?.Signer),
                ("$note", process.Inspection?.Note?.ToStorage()),
                ("$confirmed", process.Inspection?.ImageConfirmed));
            command.ExecuteNonQuery();
        }
    }

    // Alle Zeilen lesen: incremental_vacuum gibt sonst nur eine Seite frei.
    private int Execute(string sql, params (string Name, object? Value)[] parameters)
    {
        using var command = Command(sql, null, parameters);
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
        }

        reader.Close();
        return reader.RecordsAffected;
    }

    private long Scalar(string sql)
    {
        using var command = Command(sql);
        return Convert.ToInt64(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private SqliteCommand Command(string sql, SqliteTransaction? transaction = null, params (string Name, object? Value)[] parameters) =>
        Command(_connection, sql, transaction, parameters);

    internal static SqliteCommand Command(
        SqliteConnection connection, string sql, SqliteTransaction? transaction, params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.Transaction = transaction;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return command;
    }

    internal static string? Text(SqliteDataReader reader, int column) => reader.IsDBNull(column) ? null : reader.GetString(column);
}
