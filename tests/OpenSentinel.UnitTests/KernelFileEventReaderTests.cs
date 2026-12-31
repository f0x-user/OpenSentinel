using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class KernelFileEventReaderTests
{
    private const ulong Irp = 0x1111, FileObject = 0x2222, FileKey = 0x3333, Extra = 7;
    private const string Name = @"\Device\HarddiskVolume3\a\ä.txt";
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    public static TheoryData<int, int> AllLayouts
    {
        get
        {
            var data = new TheoryData<int, int>();
            foreach (var id in new[] { 10, 11, 12, 13, 14, 15, 16, 17, 24, 26, 27, 28 })
            {
                data.Add(id, 0);
                data.Add(id, 1);
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(AllLayouts))]
    public void Every_event_and_version_is_read(int eventId, int version) =>
        Assert.Equal(Expected(eventId), Read(eventId, version, Build(eventId, version)));

    [Theory]
    [MemberData(nameof(AllLayouts))]
    public void Every_truncated_length_is_rejected(int eventId, int version)
    {
        var data = Build(eventId, version);

        for (var length = 0; length < data.Length; length++)
        {
            Assert.Null(Read(eventId, version, data[..length]));
        }
    }

    [Theory]
    [InlineData(30, 1)]
    [InlineData(29, 1)]
    [InlineData(12, -1)]
    public void Unknown_event_or_negative_version_is_rejected(int eventId, int version) =>
        Assert.Null(Read(eventId, version, new byte[128]));

    [Fact]
    public void Higher_versions_are_read_like_version_1() => Assert.Equal(Expected(15), Read(15, 3, Build(15, 1)));

    private static FileEvent? Read(int eventId, int version, byte[] data) =>
        KernelFileEventReader.TryRead(eventId, version, data, Time, 42, out var result) ? result : null;

    private static FileEvent Expected(int eventId) => eventId switch
    {
        10 => new FileNamed(Time, 42, FileKey, Name, false),
        11 => new FileNamed(Time, 42, FileKey, Name, true),
        12 => new FileCreateRequested(Time, 42, Irp, FileObject, 0x1040, Name),
        13 => new FileCleanedUp(Time, 42, FileObject, FileKey),
        14 => new FileClosed(Time, 42, FileObject, FileKey),
        15 => new FileTransferRequested(Time, 42, false, Irp, FileObject, FileKey, 2),
        16 => new FileTransferRequested(Time, 42, true, Irp, FileObject, FileKey, 2),
        17 => new FileInformationRequested(Time, 42, Irp, FileObject, FileKey, 4),
        24 => new FileOperationEnded(Time, 42, Irp, Extra, 0xC0000022),
        26 => new FilePathRequested(Time, 42, FilePathOperation.Delete, Irp, FileObject, FileKey, Name),
        27 => new FilePathRequested(Time, 42, FilePathOperation.Rename, Irp, FileObject, FileKey, Name),
        _ => new FilePathRequested(Time, 42, FilePathOperation.Link, Irp, FileObject, FileKey, Name),
    };

    // Layouts wie im Manifest; Version 0 führt die Thread-Kennung als Zeiger hinter dem Irp.
    private static byte[] Build(int eventId, int version)
    {
        var bytes = new EventBytes();
        var old = version == 0;
        const ulong Thread = 0x9999;
        _ = eventId switch
        {
            10 or 11 => bytes.U64(FileKey).Text(Name),
            12 => old
                ? bytes.U64(Irp, Thread, FileObject).U32(0x1040, 0x80, 7).Text(Name)
                : bytes.U64(Irp, FileObject).U32((uint)Thread, 0x1040, 0x80, 7).Text(Name),
            13 or 14 => old
                ? bytes.U64(Irp, Thread, FileObject, FileKey)
                : bytes.U64(Irp, FileObject, FileKey).U32((uint)Thread),
            15 or 16 => old
                ? bytes.U64(0, Irp, Thread, FileObject, FileKey).U32(100, 2)
                : bytes.U64(0, Irp, FileObject, FileKey).U32((uint)Thread, 100, 2),
            24 => bytes.U64(Irp, Extra).U32(0xC0000022),
            _ => Information(bytes, eventId, old),
        };
        return bytes.ToArray();

        static EventBytes Information(EventBytes bytes, int eventId, bool old)
        {
            var infoClass = eventId == 17 ? 4u : 10u;
            _ = old
                ? bytes.U64(Irp, Thread, FileObject, FileKey, Extra).U32(infoClass)
                : bytes.U64(Irp, FileObject, FileKey, Extra).U32((uint)Thread, infoClass);
            return eventId == 17 ? bytes : bytes.Text(Name);
        }
    }
}
