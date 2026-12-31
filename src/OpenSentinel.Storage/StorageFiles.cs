namespace OpenSentinel.Storage;

/// <summary>Alles, was OpenSentinel im Datenordner ablegt und was zusammen unter die Größengrenze fällt.</summary>
internal static class StorageFiles
{
    /// <summary>Datenbank samt Begleitdateien und Archive. Fremde Dateien im Ordner zählen nicht.</summary>
    public static long Size(string directory)
    {
        var database = Path.Combine(directory, ProcessStore.FileName);
        return Length(database) + Length(database + "-wal") + Length(database + "-shm")
            + EventArchive.Files(directory).Sum(file => file.Bytes);
    }

    public static long Length(string path) => new FileInfo(path) is { Exists: true } file ? file.Length : 0;
}
