using System.IO.Compression;
using System.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class EventArchiveTests : IDisposable
{
    private static readonly DateOnly Day = new(2026, 5, 1);
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Files_rotate_at_the_size_limit_and_each_day_has_its_own()
    {
        const int max = 600;
        var archive = new EventArchive(_temp.Path, max);
        var lines = Enumerable.Range(0, 20).Select(Line).ToArray();

        foreach (var line in lines)
        {
            archive.Append(Day, Encoding.UTF8.GetBytes(line + "\n"));
        }

        archive.Append(Day.AddDays(-1), "{}\n"u8);

        var files = EventArchive.Files(_temp.Path);
        Assert.Equal(Day.AddDays(-1), files[0].Day);
        var today = files.Skip(1).ToList();
        Assert.True(today.Count > 1);
        Assert.Equal(Enumerable.Range(1, today.Count), today.Select(file => file.Number));
        Assert.All(today, file => Assert.InRange(file.Bytes, 1, max));
        Assert.Equal(lines, today.SelectMany(file => Read(file.Path)));
        Assert.Equal(files.Sum(file => file.Bytes), archive.Bytes);
    }

    [Fact]
    public void A_new_instance_starts_a_new_file_and_keeps_the_old_one()
    {
        new EventArchive(_temp.Path, 1024 * 1024).Append(Day, "a\n"u8);
        var first = Assert.Single(EventArchive.Files(_temp.Path));
        var before = File.ReadAllBytes(first.Path);

        var archive = new EventArchive(_temp.Path, 1024 * 1024);
        Assert.Equal(first.Bytes, archive.Bytes);
        archive.Append(Day, "b\n"u8);

        var files = EventArchive.Files(_temp.Path);
        Assert.Equal([1, 2], files.Select(file => file.Number));
        Assert.Equal(before, File.ReadAllBytes(first.Path));
        Assert.Equal(["a", "b"], files.SelectMany(file => Read(file.Path)));
    }

    [Fact]
    public void A_cut_off_last_section_leaves_the_earlier_ones_readable()
    {
        var archive = new EventArchive(_temp.Path, 1024 * 1024);
        archive.Append(Day, "eins\n"u8);
        archive.Append(Day, "zwei\n"u8);
        var file = Assert.Single(EventArchive.Files(_temp.Path));
        var complete = file.Bytes;
        archive.Append(Day, Encoding.UTF8.GetBytes(Line(3) + "\n"));
        using (var stream = File.OpenWrite(file.Path))
        {
            // Nur der Kopf und wenige Byte des dritten Abschnitts.
            stream.SetLength(complete + 15);
        }

        var read = new List<string>();
        using var reader = new StreamReader(new GZipStream(File.OpenRead(file.Path), CompressionMode.Decompress));
        try
        {
            while (reader.ReadLine() is { } line)
            {
                read.Add(line);
            }
        }
        catch (InvalidDataException)
        {
            // Je nach Schnitt meldet gzip den Fehler oder endet still.
        }

        Assert.Equal(["eins", "zwei"], read.Take(2));
    }

    // Zufällig, damit die Blöcke nicht auf fast nichts komprimiert werden.
    private static string Line(int number) =>
        number + new Random(number).GetString("abcdefghijklmnopqrstuvwxyz0123456789", 100);

    private static List<string> Read(string path)
    {
        using var reader = new StreamReader(new GZipStream(File.OpenRead(path), CompressionMode.Decompress));
        var result = new List<string>();
        while (reader.ReadLine() is { } line)
        {
            result.Add(line);
        }

        return result;
    }
}
