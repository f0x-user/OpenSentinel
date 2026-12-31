using System.Text;
using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class KernelProcessEventReaderTests
{
    private const string Image = @"\Device\HarddiskVolume3\Windows\System32\cmd.exe";
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Created = Time.AddSeconds(-1).AddTicks(1234567);

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(9)]
    public void Start_with_sid_is_read_completely(int version)
    {
        Assert.True(KernelProcessEventReader.TryReadStart(Extended(), version, Time, out var result));

        Assert.Equal(
            new ProcessStarted(Time, 4711, 900, Created, 12, 800, 2, true, Image, false),
            result);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(7)]
    public void Rundown_with_sid_is_marked_as_rundown(int version)
    {
        Assert.True(KernelProcessEventReader.TryReadRundown(Extended(), version, Time, out var result));

        Assert.True(result.IsRundown);
        Assert.Equal(900UL, result.SequenceNumber);
        Assert.Equal(Image, result.ImagePath);
    }

    [Theory]
    [InlineData(0, false, false)]
    [InlineData(1, true, false)]
    [InlineData(2, true, false)]
    [InlineData(0, true, true)]
    public void Old_versions_are_read_without_sequence_number(int version, bool flags, bool rundown)
    {
        var data = Basic(flags);
        ProcessStarted? result;

        Assert.True(rundown
            ? KernelProcessEventReader.TryReadRundown(data, version, Time, out result)
            : KernelProcessEventReader.TryReadStart(data, version, Time, out result));
        Assert.Equal(new ProcessStarted(Time, 4711, null, Created, 12, null, 2, null, Image, rundown), result);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void Stop_old_versions_are_read(int version)
    {
        var data = Bytes(w =>
        {
            w.Write(4711);
            w.Write(Created.ToFileTimeUtc());
            w.Write(Time.ToFileTimeUtc());
            w.Write(-1);
        });

        Assert.True(KernelProcessEventReader.TryReadStop(data, version, Time, out var result));
        Assert.Equal(new ProcessStopped(Time, 4711, null, Created, Time, -1), result);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(5)]
    public void Stop_with_sequence_number_is_read(int version)
    {
        Assert.True(KernelProcessEventReader.TryReadStop(Stop(), version, Time, out var result));
        Assert.Equal(new ProcessStopped(Time, 4711, 900, Created, Time, 7), result);
    }

    [Fact]
    public void Truncated_data_of_every_length_is_rejected()
    {
        var extended = Extended();
        for (var length = 0; length < extended.Length; length++)
        {
            Assert.False(KernelProcessEventReader.TryReadStart(extended.AsSpan(0, length), 4, Time, out _), $"v4, {length}");
            Assert.False(KernelProcessEventReader.TryReadRundown(extended.AsSpan(0, length), 2, Time, out _), $"Bestand, {length}");
        }

        foreach (var flags in new[] { false, true })
        {
            var basic = Basic(flags);
            for (var length = 0; length < basic.Length; length++)
            {
                Assert.False(KernelProcessEventReader.TryReadStart(basic.AsSpan(0, length), flags ? 1 : 0, Time, out _), $"{flags}, {length}");
            }
        }

        var stop = Stop();
        for (var length = 0; length < stop.Length; length++)
        {
            Assert.False(KernelProcessEventReader.TryReadStop(stop.AsSpan(0, length), 2, Time, out _), $"Ende, {length}");
        }
    }

    [Fact]
    public void Broken_sid_length_and_time_are_rejected()
    {
        var sid = Extended();
        sid[49] = 255;
        var time = Extended();
        time.AsSpan(12, 8).Fill(0xFF);

        Assert.False(KernelProcessEventReader.TryReadStart(sid, 4, Time, out _));
        Assert.False(KernelProcessEventReader.TryReadStart(time, 4, Time, out _));
    }

    private static byte[] Extended() => Bytes(w =>
    {
        w.Write(4711);
        w.Write(900UL);
        w.Write(Created.ToFileTimeUtc());
        w.Write(12);
        w.Write(800UL);
        w.Write(2); // Sitzung
        w.Write(0); // Flags
        w.Write(2); // Elevation-Typ
        w.Write(1); // erhöht
        w.Write((byte[])[1, 2, 0, 0, 0, 0, 0, 16, 1, 0, 0, 0, 2, 0, 0, 0]); // SID mit zwei Teilwerten
        w.Write(Encoding.Unicode.GetBytes(Image + "\0"));
    });

    private static byte[] Basic(bool flags) => Bytes(w =>
    {
        w.Write(4711);
        w.Write(Created.ToFileTimeUtc());
        w.Write(12);
        w.Write(2);
        if (flags)
        {
            w.Write(0);
        }

        w.Write(Encoding.Unicode.GetBytes(Image + "\0"));
    });

    private static byte[] Stop() => Bytes(w =>
    {
        w.Write(4711);
        w.Write(900UL);
        w.Write(Created.ToFileTimeUtc());
        w.Write(Time.ToFileTimeUtc());
        w.Write(7);
    });

    private static byte[] Bytes(Action<BinaryWriter> write)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        write(writer);
        writer.Flush();
        return stream.ToArray();
    }
}
