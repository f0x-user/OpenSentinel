using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

// Aktivitäten ab Schema 2. Zeilen mit gleichem Schlüssel werden addiert.
public sealed partial class ProcessStore
{
    private const int ActivityDeleteBatch = 1000;

    // Spalten in der Reihenfolge des Schlüssels; „created“ ist 0, wenn kein Prozess bekannt ist.
    private const string KeyColumns = "pid, created, minute, path, new_path, value_name, attribution, summary";

    private static readonly string[] FileCounterColumns =
    [
        "opens", "reads", "bytes_read", "writes", "bytes_written", "creates", "overwrites",
        "attribute_changes", "deletes", "renames", "denied", "failed", "not_found",
    ];

    private static readonly string[] RegistryCounterColumns =
        ["opens", "creates", "deletes", "set_values", "delete_values", "read_values", "denied", "failed", "not_found"];

    private SqliteCommand? _fileUpsert;
    private SqliteCommand? _registryUpsert;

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

    private void SaveActivities(
        IReadOnlyCollection<FileActivity> files, IReadOnlyCollection<RegistryActivity> registry, SqliteTransaction transaction)
    {
        // Vorbereitete Befehle werden wiederverwendet, sonst reicht der Durchsatz nicht.
        if (files.Count > 0)
        {
            _fileUpsert ??= Upsert("file_activity", FileCounterColumns);
            _fileUpsert.Transaction = transaction;
            foreach (var (key, category, c) in files)
            {
                Execute(_fileUpsert, key, (int)category,
                    [c.Opens, c.Reads, c.BytesRead, c.Writes, c.BytesWritten, c.Creates, c.Overwrites,
                        c.AttributeChanges, c.Deletes, c.Renames, c.Denied, c.Failed, c.NotFound]);
            }
        }

        if (registry.Count > 0)
        {
            _registryUpsert ??= Upsert("registry_activity", RegistryCounterColumns);
            _registryUpsert.Transaction = transaction;
            foreach (var (key, category, c) in registry)
            {
                Execute(_registryUpsert, key, (int)category,
                    [c.Opens, c.Creates, c.Deletes, c.SetValues, c.DeleteValues, c.ReadValues, c.Denied, c.Failed, c.NotFound]);
            }
        }

        static void Execute(SqliteCommand command, ActivityKey key, int category, ReadOnlySpan<long> counters)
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

            command.ExecuteNonQuery();
        }
    }

    private SqliteCommand Upsert(string table, string[] counters)
    {
        string[] columns = [.. KeyColumns.Split(", "), "category", .. counters];
        var command = _connection.CreateCommand();
        command.CommandText =
            $"""
            INSERT INTO {table} ({string.Join(", ", columns)}) VALUES ({string.Join(", ", columns.Select(column => "$" + column))})
            ON CONFLICT ({KeyColumns}) DO UPDATE SET
                category = MAX(category, excluded.category),
                {string.Join(", ", counters.Select(column => $"{column} = {column} + excluded.{column}"))}
            """;
        foreach (var column in columns)
        {
            command.Parameters.Add(new SqliteParameter { ParameterName = "$" + column });
        }

        return command;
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

    // Aus der Tabelle mit dem ältesten Eintrag; leere Tabellen stehen am Ende.
    private int DeleteOldestActivities()
    {
        var (table, time) = new[]
        {
            (Table: "file_activity", Time: "minute"),
            (Table: "registry_activity", Time: "minute"),
            (Table: "connections", Time: "last"),
            (Table: "dns_queries", Time: "minute"),
        }.MinBy(entry => Scalar($"SELECT IFNULL(MIN({entry.Time}), 9223372036854775807) FROM {entry.Table}"));
        return Execute(
            $"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY {time}, id LIMIT $limit)",
            ("$limit", ActivityDeleteBatch));
    }
}
