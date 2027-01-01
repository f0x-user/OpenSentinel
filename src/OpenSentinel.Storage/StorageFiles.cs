namespace OpenSentinel.Storage;

/// <summary>Alles, was OpenSentinel im Datenordner ablegt und was zusammen unter die Größengrenze fällt.</summary>
internal static class StorageFiles
{
    private const string DamagedPrefix = "damaged-";

    private static readonly string[] Parts = ["", "-wal"];

    /// <summary>
    /// Stellt eine beschädigte Datenbank beiseite, statt sie zu löschen. Es gibt höchstens eine solche Kopie, eine
    /// ältere wird ersetzt. Sie zählt nicht zur Größengrenze.
    /// </summary>
    /// <exception cref="IOException">Etwa weil gerade jemand liest; dann bleibt alles, wie es ist.</exception>
    public static void SetAside(string database)
    {
        // Die Datenbank zuerst: Ist sie geöffnet, scheitert schon dieser Schritt.
        File.Move(database, DamagedPath(database), overwrite: true);
        if (File.Exists(database + "-wal"))
        {
            File.Move(database + "-wal", DamagedPath(database) + "-wal", overwrite: true);
        }
        else
        {
            File.Delete(DamagedPath(database) + "-wal");
        }

        File.Delete(database + "-shm");
    }

    /// <summary>Löscht die beiseitegestellte Datenbank nach Ablauf der Aufbewahrungszeit.</summary>
    public static void DeleteDamagedBefore(string database, DateTime cutoffUtc)
    {
        var copy = DamagedPath(database);
        if (File.Exists(copy) && File.GetLastWriteTimeUtc(copy) < cutoffUtc)
        {
            foreach (var part in Parts)
            {
                File.Delete(copy + part);
            }
        }
    }

    public static string DamagedPath(string database) =>
        Path.Combine(Path.GetDirectoryName(database)!, DamagedPrefix + Path.GetFileName(database));

    /// <summary>Datenbank samt Begleitdateien und Archive. Fremde Dateien im Ordner zählen nicht.</summary>
    public static long Size(string directory)
    {
        var database = Path.Combine(directory, ProcessStore.FileName);
        return Length(database) + Length(database + "-wal") + Length(database + "-shm")
            + EventArchive.Files(directory).Sum(file => file.Bytes);
    }

    /// <summary>Jede Datei, die OpenSentinel im Datenordner anlegen kann, auch wenn es sie gerade nicht gibt.</summary>
    public static IReadOnlyList<string> All(string directory)
    {
        var database = Path.Combine(directory, ProcessStore.FileName);
        string[] databases = [database, DamagedPath(database)];
        return
        [
            .. databases.SelectMany(path => new[] { path, path + "-wal", path + "-shm" }),
            Path.Combine(directory, ProcessStore.LockFileName),
            .. EventArchive.Files(directory).Select(file => file.Path),
        ];
    }

    public static long Length(string path) => new FileInfo(path) is { Exists: true } file ? file.Length : 0;
}
