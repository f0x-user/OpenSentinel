using OpenSentinel.Core.Collections;
using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class EventClockTests
{
    private const long Frequency = 10_000_000;
    private static readonly DateTime Start = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private DateTime _utc = Start;
    private long _counter = 1_000_000;

    private EventClock Create() => new(() => _utc, () => _counter, Frequency);

    private void Advance(TimeSpan system, TimeSpan counter)
    {
        _utc += system;
        _counter += counter.Ticks;
    }

    [Fact]
    public void Times_stay_unchanged_while_both_clocks_agree()
    {
        var clock = Create();
        Advance(TimeSpan.FromHours(5), TimeSpan.FromHours(5));

        Assert.Equal(_utc, clock.Correct(_utc));
    }

    [Theory]
    [InlineData(-600)]
    [InlineData(3600)]
    public void Adjusted_system_clock_is_followed(int seconds)
    {
        var clock = Create();
        var minute = TimeSpan.FromMinutes(1);
        Advance(minute + TimeSpan.FromSeconds(seconds), minute);

        // So rechnet TraceEvent: Startzeit plus Zähler.
        Assert.Equal(_utc, clock.Correct(Start + minute));
    }

    [Fact]
    public void Clock_is_compared_at_most_once_per_second()
    {
        var clock = Create();
        Advance(TimeSpan.FromSeconds(30), TimeSpan.FromMilliseconds(500));

        Assert.Equal(Start, clock.Correct(Start));
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, true)]
    [InlineData(5, false)]
    [InlineData(10, false)]
    [InlineData(11, true)]
    public void Deadline_is_due_when_reached_or_when_the_clock_was_set_back(int secondsAhead, bool due) =>
        Assert.Equal(due, Deadline.IsDue(Start, Start.AddSeconds(secondsAhead), TimeSpan.FromSeconds(10)));
}
