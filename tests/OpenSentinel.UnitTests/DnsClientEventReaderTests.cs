using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class DnsClientEventReaderTests
{
    private const string Name = "Example.org.";
    private const string Results = "172.66.147.243;104.20.23.154;";
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    public static TheoryData<int, int> Layouts => new() { { 3018, 1 }, { 3018, 2 }, { 3020, 1 }, { 3020, 2 } };

    [Theory]
    [MemberData(nameof(Layouts))]
    public void Every_event_and_version_is_read(int eventId, int version) =>
        Assert.Equal(new DnsAnswered(Time, 900, 1234, Name, 28, 9003, Results), Read(eventId, version, Build(version)));

    [Theory]
    [MemberData(nameof(Layouts))]
    public void Every_truncated_length_is_rejected(int eventId, int version)
    {
        var data = Build(version);

        for (var length = 0; length < data.Length; length++)
        {
            Assert.Null(Read(eventId, version, data[..length]));
        }
    }

    [Theory]
    [InlineData(3020, 0)]
    [InlineData(3018, 0)]
    [InlineData(3020, 3)]
    [InlineData(3008, 1)]
    public void Version_without_client_process_and_other_events_are_rejected(int eventId, int version) =>
        Assert.Null(Read(eventId, version, Build(2)));

    private static DnsAnswered? Read(int eventId, int version, byte[] data) =>
        DnsClientEventReader.TryRead(eventId, version, data, Time, 900, out var result) ? result : null;

    private static byte[] Build(int version)
    {
        var bytes = new EventBytes().Text(Name).U32(28, 5, 6, 9003).Text(Results).U32(1234);
        return (version == 2 ? bytes.U64(0xABCD) : bytes).ToArray();
    }
}
