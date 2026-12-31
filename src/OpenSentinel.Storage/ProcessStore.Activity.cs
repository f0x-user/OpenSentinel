using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using SQLitePCL;

namespace OpenSentinel.Storage;

// Aktivitäten ab Schema 2. Zeilen mit gleichem Schlüssel werden addiert, solange sie zu den zuletzt geschriebenen gehören.
public sealed partial class ProcessStore
{
    // Spalten in der Reihenfolge des Schlüssels; „created“ ist 0, wenn kein Prozess bekannt ist.
    private const string KeyColumns = "pid, created, minute, path, new_path, value_name, attribution, summary";

    private static readonly string[] FileCounterColumns =
    [
        "opens", "reads", "bytes_read", "writes", "bytes_written", "creates", "overwrites",
        "attribute_changes", "deletes", "renames", "denied", "failed", "not_found",
    ];

    private static readonly string[] RegistryCounterColumns =
        ["opens", "creates", "deletes", "set_values", "delete_values", "read_values", "denied", "failed", "not_found"];

    private ActivityWriter? _files;
    private ActivityWriter? _registry;

    public IReadOnlyList<FileActivity> ReadFileActivity() => ReadFileActivity(_connection, "");

    public IReadOnlyList<RegistryActivity> ReadRegistryActivity() => ReadRegistryActivity(_connection, "");

    internal static List<FileActivity> ReadFileActivity(
        SqliteConnection connection, string filter, params (string Name, object? Value)[] parameters) => Read(
        connection,
        "file_activity",
        filter,
        parameters,
        FileCounterColumns,
        (key, category, counter) => new FileActivity(key, (FileCategory)category, new FileCounters
        {
            Opens = counter(0),
            Reads = counter(1),
            BytesRead = counter(2),
            Writes = counter(3),
            BytesWritten = counter(4),
            Creates = counter(5),
            Overwrites = counter(6),
            AttributeChanges = counter(7),
            Deletes = counter(8),
            Renames = counter(9),
            Denied = counter(10),
            Failed = counter(11),
            NotFound = counter(12),
        }));

    internal static List<RegistryActivity> ReadRegistryActivity(
        SqliteConnection connection, string filter, params (string Name, object? Value)[] parameters) => Read(
        connection,
        "registry_activity",
        filter,
        parameters,
        RegistryCounterColumns,
        (key, category, counter) => new RegistryActivity(key, (RegistryCategory)category, new RegistryCounters
        {
            Opens = counter(0),
            Creates = counter(1),
            Deletes = counter(2),
            SetValues = counter(3),
            DeleteValues = counter(4),
            ReadValues = counter(5),
            Denied = counter(6),
            Failed = counter(7),
            NotFound = counter(8),
        }));

    private void MigrateToSchema2(SqliteTransaction transaction)
    {
        using var command = Command(
            $"""
            ALTER TABLE processes ADD COLUMN image_confirmed INTEGER;
            ALTER TABLE monitoring_gaps ADD COLUMN source INTEGER NOT NULL DEFAULT 0;
            {CreateTable("file_activity", FileCounterColumns)}
            {CreateTable("registry_activity", RegistryCounterColumns)}
            PRAGMA user_version = 2;
            """,
            transaction);
        command.ExecuteNonQuery();

        static string CreateTable(string table, string[] counters) =>
            $"""
            CREATE TABLE {table} (
                id INTEGER PRIMARY KEY,
                pid INTEGER NOT NULL,
                created INTEGER NOT NULL,
                minute INTEGER NOT NULL,
                path TEXT NOT NULL COLLATE NOCASE,
                new_path TEXT NOT NULL COLLATE NOCASE,
                value_name TEXT NOT NULL COLLATE NOCASE,
                attribution INTEGER NOT NULL,
                summary INTEGER NOT NULL,
                category INTEGER NOT NULL,
                {string.Join(", ", counters.Select(column => $"{column} INTEGER NOT NULL"))},
                UNIQUE ({KeyColumns})
            );
            CREATE INDEX {table}_minute ON {table} (minute);
            """;
    }

    // Der frühere eindeutige Index enthielt den ganzen Pfad: Bei vielen verschiedenen Dateien lag jede Zeile auf einer
    // anderen Seite, Schreiben und Löschen kosteten ein Vielfaches. Ohne ihn wird angehängt und am Stück gelöscht.
    private void MigrateToSchema7(SqliteTransaction transaction)
    {
        foreach (var (table, counters) in new[] { ("file_activity", FileCounterColumns), ("registry_activity", RegistryCounterColumns) })
        {
            var columns = $"id, {KeyColumns}, category, {string.Join(", ", counters)}";
            using var command = Command(
                $"""
                DROP INDEX {table}_minute;
                ALTER TABLE {table} RENAME TO {table}_old;
                CREATE TABLE {table} (
                    id INTEGER PRIMARY KEY,
                    pid INTEGER NOT NULL,
                    created INTEGER NOT NULL,
                    minute INTEGER NOT NULL,
                    path TEXT NOT NULL COLLATE NOCASE,
                    new_path TEXT NOT NULL COLLATE NOCASE,
                    value_name TEXT NOT NULL COLLATE NOCASE,
                    attribution INTEGER NOT NULL,
                    summary INTEGER NOT NULL,
                    category INTEGER NOT NULL,
                    {string.Join(", ", counters.Select(column => $"{column} INTEGER NOT NULL"))}
                );
                INSERT INTO {table} ({columns}) SELECT {columns} FROM {table}_old ORDER BY id;
                DROP TABLE {table}_old;
                CREATE INDEX {table}_minute ON {table} (minute);
                CREATE INDEX {table}_process ON {table} (pid, created, minute);
                """,
                transaction);
            // Bei einer vollen Datenbank dauert das länger als die übliche Zeitgrenze.
            command.CommandTimeout = 0;
            command.ExecuteNonQuery();
        }

        using var version = Command("PRAGMA user_version = 7", transaction);
        version.ExecuteNonQuery();
    }

    private void SaveActivities(
        IReadOnlyCollection<FileActivity> files, IReadOnlyCollection<RegistryActivity> registry, SqliteTransaction transaction)
    {
        // Vorbereitete Befehle werden wiederverwendet, sonst reicht der Durchsatz nicht.
        if (files.Count > 0)
        {
            _files ??= new ActivityWriter(_connection, "file_activity", FileCounterColumns);
            foreach (var (key, category, c) in files)
            {
                _files.Add(transaction, key, (int)category,
                    [c.Opens, c.Reads, c.BytesRead, c.Writes, c.BytesWritten, c.Creates, c.Overwrites,
                        c.AttributeChanges, c.Deletes, c.Renames, c.Denied, c.Failed, c.NotFound]);
            }
        }

        if (registry.Count > 0)
        {
            _registry ??= new ActivityWriter(_connection, "registry_activity", RegistryCounterColumns);
            foreach (var (key, category, c) in registry)
            {
                _registry.Add(transaction, key, (int)category,
                    [c.Opens, c.Creates, c.Deletes, c.SetValues, c.DeleteValues, c.ReadValues, c.Denied, c.Failed, c.NotFound]);
            }
        }
    }

    /// <summary>
    /// Fügt Zeilen an und addiert auf eine Zeile gleichen Schlüssels, solange sie zu den zuletzt geschriebenen gehört.
    /// Danach, etwa nach einem Neustart, entsteht für dieselbe Minute eine zweite Zeile mit dem Rest.
    /// </summary>
    private sealed class ActivityWriter : IDisposable
    {
        private const int MaxRecent = 50_000;

        private readonly SqliteConnection _connection;
        private readonly SqliteCommand _insert;
        private readonly SqliteCommand _update;
        private BoundedMap<ActivityKey, long> _recent = new(MaxRecent, KeyComparer.Instance);

        public ActivityWriter(SqliteConnection connection, string table, string[] counters)
        {
            _connection = connection;
            string[] columns = [.. KeyColumns.Split(", "), "category", .. counters];
            _insert = Create(
                $"INSERT INTO {table} ({string.Join(", ", columns)}) VALUES ({string.Join(", ", columns.Select(column => "$" + column))})",
                columns);
            // Der Vergleich über die Nummer hinaus schützt davor, dass sie nach dem Löschen neu vergeben wurde.
            _update = Create(
                $"""
                UPDATE {table} SET category = MAX(category, $category),
                    {string.Join(", ", counters.Select(column => $"{column} = {column} + ${column}"))}
                WHERE id = $id AND {string.Join(" AND ", KeyColumns.Split(", ").Select(column => $"{column} = ${column}"))}
                """,
                [.. columns, "id"]);
        }

        /// <summary>Nach einer zurückgenommenen Transaktion stimmen die gemerkten Nummern nicht mehr.</summary>
        public void Forget() => _recent = new(MaxRecent, KeyComparer.Instance);

        public void Add(SqliteTransaction transaction, ActivityKey key, int category, ReadOnlySpan<long> counters)
        {
            if (_recent.TryGetValue(key, out var id))
            {
                Bind(_update, key, category, counters);
                _update.Parameters[^1].Value = id;
                _update.Transaction = transaction;
                if (_update.ExecuteNonQuery() > 0)
                {
                    return;
                }
            }

            Bind(_insert, key, category, counters);
            _insert.Transaction = transaction;
            _insert.ExecuteNonQuery();
            _recent.Set(key, raw.sqlite3_last_insert_rowid(_connection.Handle), out _);
        }

        public void Dispose()
        {
            _insert.Dispose();
            _update.Dispose();
        }

        private SqliteCommand Create(string sql, string[] parameters)
        {
            var command = _connection.CreateCommand();
            command.CommandText = sql;
            foreach (var name in parameters)
            {
                command.Parameters.Add(new SqliteParameter { ParameterName = "$" + name });
            }

            return command;
        }

        private static void Bind(SqliteCommand command, ActivityKey key, int category, ReadOnlySpan<long> counters)
        {
            var parameters = command.Parameters;
            parameters[0].Value = key.ProcessId;
            parameters[1].Value = key.ProcessCreatedUtc?.ToFileTimeUtc() ?? 0;
            parameters[2].Value = key.MinuteUtc.ToFileTimeUtc();
            parameters[3].Value = key.Path;
            parameters[4].Value = key.NewPath;
            parameters[5].Value = key.ValueName;
            parameters[6].Value = (int)key.Attribution;
            parameters[7].Value = key.IsSummary;
            parameters[8].Value = category;
            for (var i = 0; i < counters.Length; i++)
            {
                parameters[9 + i].Value = counters[i];
            }
        }
    }

    // Wie die Spalten: Groß- und Kleinschreibung zählt nicht.
    private sealed class KeyComparer : IEqualityComparer<ActivityKey>
    {
        public static readonly KeyComparer Instance = new();

        public bool Equals(ActivityKey? x, ActivityKey? y) =>
            x is null || y is null ? ReferenceEquals(x, y) : Normalize(x) == Normalize(y)
                && Same(x.Path, y.Path) && Same(x.NewPath, y.NewPath) && Same(x.ValueName, y.ValueName);

        public int GetHashCode(ActivityKey key) => HashCode.Combine(
            key.ProcessId, key.MinuteUtc, key.Attribution, key.IsSummary, Hash(key.Path), Hash(key.NewPath), Hash(key.ValueName));

        private static ActivityKey Normalize(ActivityKey key) => key with { Path = "", NewPath = "", ValueName = "" };

        private static bool Same(string x, string y) => string.Equals(x, y, StringComparison.OrdinalIgnoreCase);

        private static int Hash(string text) => StringComparer.OrdinalIgnoreCase.GetHashCode(text);
    }

    private static List<T> Read<T>(
        SqliteConnection connection,
        string table,
        string filter,
        (string Name, object? Value)[] parameters,
        string[] counters,
        Func<ActivityKey, int, Func<int, long>, T> create)
    {
        using var command = Command(
            connection,
            $"SELECT {KeyColumns}, category, {string.Join(", ", counters)} FROM {table} {Ordered(filter, "minute")}",
            null,
            parameters);
        using var reader = command.ExecuteReader();
        var result = new List<T>();
        while (reader.Read())
        {
            var created = reader.GetInt64(1);
            var key = new ActivityKey(
                reader.GetInt32(0),
                created == 0 ? null : DateTime.FromFileTimeUtc(created),
                DateTime.FromFileTimeUtc(reader.GetInt64(2)),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                (AttributionQuality)reader.GetInt32(6),
                reader.GetBoolean(7));
            result.Add(create(key, reader.GetInt32(8), index => reader.GetInt64(9 + index)));
        }

        return result;
    }

    // Ohne eigene Sortierung im Filter die älteste Zeile zuerst.
    private static string Ordered(string filter, string time) =>
        filter.Contains("ORDER BY", StringComparison.Ordinal) ? filter : $"{filter} ORDER BY {time}, id";
}
