using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Storage;

/// <summary>Liest Warnungen, während der Dienst schreiben darf: ohne Umstellung, Aufräumen oder Schreiben.</summary>
public static class AlertReader
{
    /// <summary>Älteste zuerst; leer bei einer Datenbank von vor den Warnungen.</summary>
    /// <param name="directory">Ordner einer vorhandenen Datenbank.</param>
    public static IReadOnlyList<Alert> Read(string directory)
    {
        var path = Path.Combine(directory, ProcessStore.FileName);
        try
        {
            using var connection = new SqliteConnection(
                new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version";
            var version = Convert.ToInt64(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
            if (version > ProcessStore.SchemaVersion)
            {
                throw new StorageException(
                    $"Datenbank „{path}“ stammt von einer neueren Version (Schema {version}, unterstützt wird {ProcessStore.SchemaVersion}).");
            }

            return version < ProcessStore.AlertSchemaVersion ? [] : ProcessStore.ReadAlerts(connection);
        }
        catch (Exception exception) when (exception is SqliteException or JsonException or FormatException or InvalidDataException)
        {
            throw new StorageException($"Datenbank „{path}“ kann nicht gelesen werden: {exception.Message}", exception);
        }
    }
}
