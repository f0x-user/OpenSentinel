using Microsoft.Data.Sqlite;

namespace OpenSentinel.Storage;

// Bestätigungen und Konfigurationsprotokoll ab Schema 5.
public sealed partial class ProcessStore
{
    private const int ConfigurationRetentionDays = 365;
    private const int MaxConfigurationChanges = 1000;

    /// <summary>
    /// Vergleicht die Einstellungen mit dem letzten Start und hält Änderungen fest. Beim ersten Mal gibt es keine.
    /// </summary>
    /// <returns>Die Namen der geänderten Einstellungen.</returns>
    public IReadOnlyList<string> RecordConfiguration(IReadOnlyDictionary<string, string> settings, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var previous = new Dictionary<string, string>();
        using (var select = Command("SELECT name, value FROM settings"))
        using (var reader = select.ExecuteReader())
        {
            while (reader.Read())
            {
                previous[reader.GetString(0)] = reader.GetString(1);
            }
        }

        var changed = settings.Where(setting => previous.GetValueOrDefault(setting.Key) != setting.Value).ToArray();
        using var transaction = _connection.BeginTransaction();
        foreach (var (name, value) in changed)
        {
            using var update = Command(
                "INSERT INTO settings (name, value) VALUES ($name, $value) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                transaction,
                ("$name", name),
                ("$value", value));
            update.ExecuteNonQuery();
            if (previous.Count == 0)
            {
                continue;
            }

            using var insert = Command(
                "INSERT INTO configuration_changes (time, name, old, new) VALUES ($time, $name, $old, $new)",
                transaction,
                ("$time", nowUtc.ToFileTimeUtc()),
                ("$name", name),
                ("$old", previous.GetValueOrDefault(name, "")),
                ("$new", value));
            insert.ExecuteNonQuery();
        }

        transaction.Commit();
        return previous.Count == 0 ? [] : [.. changed.Select(setting => setting.Key)];
    }

    private void MigrateToSchema5(SqliteTransaction transaction)
    {
        using var command = Command(
            """
            ALTER TABLE alerts ADD COLUMN acknowledged INTEGER;
            CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE configuration_changes (
                id INTEGER PRIMARY KEY, time INTEGER NOT NULL, name TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL
            );
            PRAGMA user_version = 5;
            """,
            transaction);
        command.ExecuteNonQuery();
    }

    private void ApplyConfigurationRetention(DateTime nowUtc) =>
        Execute(
            """
            DELETE FROM configuration_changes WHERE time < $cutoff
                OR id NOT IN (SELECT id FROM configuration_changes ORDER BY id DESC LIMIT $limit)
            """,
            ("$cutoff", (nowUtc - TimeSpan.FromDays(ConfigurationRetentionDays)).ToFileTimeUtc()),
            ("$limit", MaxConfigurationChanges));
}
