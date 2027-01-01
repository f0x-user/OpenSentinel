using System.Buffers.Binary;
using System.Text;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.UnitTests;

public class PipeProtocolTests
{
    private const string Time = "\"2026-06-01T12:00:00Z\"";
    private static readonly DateTime Now = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public static TheoryData<PipeRequest> Requests =>
    [
        new StatusRequest(),
        new ProcessesRequest(),
        new ProcessDetailsRequest(new ProcessKey(4, DateTime.FromFileTimeUtc(0))),
        new TimelineRequest(Now.AddHours(-1), Now, [TimelineKind.File, TimelineKind.Dns], "ü%_'\"", new ProcessKey(5, Now), 1000),
        new AlertsRequest(),
        new AlertDetailsRequest(Guid.NewGuid()),
        new AcknowledgeRequest(Guid.NewGuid(), RiskLevel.High),
    ];

    [Theory]
    [MemberData(nameof(Requests))]
    public void Requests_survive_the_round_trip(PipeRequest request) =>
        Assert.Equivalent(request, PipeProtocol.ParseRequest(PipeProtocol.ToFrame(request).AsSpan(4)), strict: true);

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"type":"shutdown"}""")]
    [InlineData("""{"type":"System.Diagnostics.Process, System"}""")]
    [InlineData("""{"$type":"status"}""")]
    [InlineData("""{"type":"status","extra":1}""")]
    [InlineData("""{"type":"status"} {"type":"status"}""")]
    [InlineData("""{"type":"alert"}""")]
    [InlineData("""{"type":"alert","id":"x"}""")]
    [InlineData("""{"type":"alert","id":"5b0f1c0e-6f3c-4d52-9a55-6d6a3c1b7f10","id":"5b0f1c0e-6f3c-4d52-9a55-6d6a3c1b7f11"}""")]
    [InlineData("""{"type":"acknowledge","id":"5b0f1c0e-6f3c-4d52-9a55-6d6a3c1b7f10","level":99}""")]
    [InlineData("""{"type":"process","process":{"processId":-1,"createdUtc":"2026-06-01T12:00:00Z"}}""")]
    [InlineData("""{"type":"process","process":{"processId":1,"createdUtc":"2026-06-01T12:00:00"}}""")]
    [InlineData("""{"type":"process","process":{"processId":1,"createdUtc":"0001-01-01T00:00:00Z"}}""")]
    public void Anything_unexpected_is_rejected(string json) =>
        Assert.Throws<InvalidDataException>(() => PipeProtocol.ParseRequest(Encoding.UTF8.GetBytes(json)));

    [Theory]
    [InlineData(Time, Time, "[0]", "null", 1, true)]
    [InlineData(Time, Time, "[]", "null", 1, false)]
    [InlineData(Time, Time, "null", "null", 1, false)]
    [InlineData(Time, Time, "[42]", "null", 1, false)]
    [InlineData(Time, Time, "[0]", "null", 0, false)]
    [InlineData(Time, Time, "[0]", "null", 1001, false)]
    [InlineData(Time, "\"2026-06-01T11:00:00Z\"", "[0]", "null", 1, false)]
    [InlineData("\"1990-01-01T00:00:00Z\"", Time, "[0]", "null", 1, false)]
    [InlineData("\"2026-06-01T12:00:00+02:00\"", Time, "[0]", "null", 1, false)]
    public void Timeline_values_are_checked(string from, string to, string kinds, string search, int limit, bool isValid)
    {
        var json = Encoding.UTF8.GetBytes(
            $$"""{"type":"timeline","fromUtc":{{from}},"toUtc":{{to}},"kinds":{{kinds}},"search":{{search}},"process":null,"limit":{{limit}}}""");

        if (isValid)
        {
            Assert.IsType<TimelineRequest>(PipeProtocol.ParseRequest(json));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => PipeProtocol.ParseRequest(json));
        }
    }

    [Fact]
    public void Long_search_and_many_kinds_are_rejected()
    {
        Assert.False(new TimelineRequest(Now, Now, [TimelineKind.File], new string('a', 201), null, 1).IsValid);
        Assert.False(new TimelineRequest(Now, Now, [.. Enumerable.Repeat(TimelineKind.File, 21)], null, null, 1).IsValid);
    }

    [Fact]
    public void Deep_nesting_is_rejected() =>
        Assert.Throws<InvalidDataException>(() => PipeProtocol.ParseRequest(
            Encoding.UTF8.GetBytes("""{"type":"status","x":""" + new string('[', 5000) + new string(']', 5000) + "}")));

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    [InlineData(PipeProtocol.MaxRequestBytes + 1)]
    public async Task Length_is_checked_before_reading(int length)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        using var stream = new MemoryStream(header);

        await Assert.ThrowsAsync<InvalidDataException>(() => PipeProtocol.ReadFrameAsync(stream, PipeProtocol.MaxRequestBytes, Token));
    }

    [Fact]
    public async Task Closed_stream_ends_and_partial_messages_fail()
    {
        Assert.Null(await PipeProtocol.ReadFrameAsync(new MemoryStream(), 100, Token));
        await Assert.ThrowsAsync<InvalidDataException>(() => PipeProtocol.ReadFrameAsync(new MemoryStream([5, 0]), 100, Token));
        await Assert.ThrowsAsync<InvalidDataException>(() => PipeProtocol.ReadFrameAsync(new MemoryStream([5, 0, 0, 0, 1]), 100, Token));
    }

    [Fact]
    public void Too_large_answer_becomes_an_error()
    {
        var empty = OpenSentinel.Core.Text.LocalText.Empty;
        var entry = new TimelineEntry(Now, TimelineKind.File, 1, Now, new string('x', 9000), empty, empty, empty, null, null, null);

        var frame = PipeProtocol.ToFrame(new TimelineResponse([.. Enumerable.Repeat(entry, 1000)], false));

        Assert.Equal(new ErrorResponse(PipeError.TooLarge), PipeProtocol.ParseResponse(frame.AsSpan(4)));
    }
}
