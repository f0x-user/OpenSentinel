using System.Globalization;
using System.IO.Compression;

namespace OpenSentinel.Storage;

/// <summary>
/// Rotierende, komprimierte JSONL-Archive im Datenordner, je Datei nur Einträge eines UTC-Tages. Jeder Block ist ein
/// abgeschlossener gzip-Abschnitt: Ein Absturz beschädigt höchstens den letzten. Nicht threadsicher.
/// </summary>
internal sealed class EventArchive(string directory, long maxFileBytes)
{
    private const string Prefix = "archive-";
    private const string Suffix = ".jsonl.gz";
    private const string DayFormat = "yyyy-MM-dd";

    // Die Dateien dieses Laufs. Ältere werden nie fortgesetzt, ihr Ende könnte unvollständig sein.
    private readonly Dictionary<DateOnly, int> _current = [];

    public long Bytes { get; private set; } = Files(directory).Sum(file => file.Bytes);

    /// <summary>Alle Archive, älteste zuerst. Andere Dateien werden übergangen.</summary>
    public static IReadOnlyList<ArchiveFile> Files(string directory) =>
    [
        .. new DirectoryInfo(directory).EnumerateFiles($"{Prefix}*{Suffix}")
            .Select(file => Parse(file.Name) is var (day, number) ? new ArchiveFile(file.FullName, day, number, file.Length) : null)
            .OfType<ArchiveFile>()
            .OrderBy(file => file.Day)
            .ThenBy(file => file.Number),
    ];

    /// <summary>Hängt einen Block an und kehrt erst zurück, wenn er auf dem Datenträger steht.</summary>
    /// <param name="lines">JSON-Zeilen in UTF-8, jede mit Zeilenende.</param>
    public void Append(DateOnly day, ReadOnlySpan<byte> lines)
    {
        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(lines);
        }

        if (!_current.TryGetValue(day, out var number)
            || StorageFiles.Length(PathOf(day, number)) is var length && length > 0 && length + buffer.Length > maxFileBytes)
        {
            number = Files(directory).Where(file => file.Day == day).Select(file => file.Number).DefaultIfEmpty().Max() + 1;
        }

        // Erst nach dem Schreiben wieder eintragen: Nach einem Fehler beginnt eine neue Datei.
        _current.Remove(day);
        var path = PathOf(day, number);
        var before = StorageFiles.Length(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 0);
            buffer.WriteTo(stream);
            stream.Flush(flushToDisk: true);
        }
        finally
        {
            // Auch ein halb geschriebener Block belegt Platz.
            Bytes += StorageFiles.Length(path) - before;
        }

        _current[day] = number;
    }

    /// <summary>Löscht die älteste Datei, die sich löschen lässt. Eine gesperrte darf die Größengrenze nicht aufheben.</summary>
    /// <returns>Die Datei, oder <see langword="null"/>, wenn es keine gibt.</returns>
    public ArchiveFile? DeleteOldest()
    {
        var files = Files(directory);
        // Bei der Gelegenheit neu zählen: Ein Administrator kann Archive selbst entfernt haben.
        Bytes = files.Sum(file => file.Bytes);
        return files.FirstOrDefault(file => TryDelete(file) is null);
    }

    /// <summary>Löscht Dateien, deren Tag vollständig vor <paramref name="cutoffUtc"/> liegt.</summary>
    /// <exception cref="IOException">Mindestens eine ließ sich nicht löschen; die übrigen sind entfernt.</exception>
    public void DeleteBefore(DateTime cutoffUtc)
    {
        var failures = Files(directory).Where(file => file.EndUtc <= cutoffUtc).Select(TryDelete).OfType<Exception>().ToList();
        Bytes = Files(directory).Sum(file => file.Bytes);
        if (failures.Count > 0)
        {
            throw new IOException($"{failures.Count} abgelaufene Archive sind nicht löschbar: {failures[0].Message}", failures[0]);
        }
    }

    private Exception? TryDelete(ArchiveFile file)
    {
        try
        {
            File.Delete(file.Path);
            Bytes -= file.Bytes;
            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return exception;
        }
    }

    private string PathOf(DateOnly day, int number) => Path.Combine(
        directory,
        string.Create(CultureInfo.InvariantCulture, $"{Prefix}{day.ToString(DayFormat, CultureInfo.InvariantCulture)}-{number:D6}{Suffix}"));

    private static (DateOnly Day, int Number)? Parse(string name)
    {
        var middle = name.AsSpan(Prefix.Length, name.Length - Prefix.Length - Suffix.Length);
        return middle.Length > DayFormat.Length + 1 && middle[DayFormat.Length] == '-'
            && DateOnly.TryParseExact(middle[..DayFormat.Length], DayFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)
            && int.TryParse(middle[(DayFormat.Length + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                ? (day, number)
                : null;
    }
}

/// <param name="Day">Der UTC-Tag aller Einträge.</param>
internal sealed record ArchiveFile(string Path, DateOnly Day, int Number, long Bytes)
{
    public DateTime StartUtc => Day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);

    public DateTime EndUtc => StartUtc.AddDays(1);
}
