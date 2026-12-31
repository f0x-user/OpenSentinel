using System.Diagnostics;
using OpenSentinel.Network;

namespace OpenSentinel.UnitTests;

public class DnsServiceIdentityTests
{
    private readonly Clock _clock = new();
    private int? _current = 100;
    private int _queries;

    [Fact]
    public void Service_process_is_cached_and_asked_again_at_most_once_per_second()
    {
        var identity = Create();

        Assert.True(identity.IsService(100));
        Assert.True(identity.IsService(100));
        Assert.Equal(1, _queries);

        _current = 200;
        Assert.False(identity.IsService(200));
        Assert.Equal(1, _queries);

        _clock.Ticks += TimeSpan.TicksPerSecond;
        Assert.True(identity.IsService(200));
        Assert.False(identity.IsService(100));
        Assert.Equal(2, _queries);
    }

    [Fact]
    public void Reused_process_id_is_not_accepted_for_longer_than_five_seconds()
    {
        var identity = Create();
        Assert.True(identity.IsService(100));

        _current = null;
        _clock.Ticks += 5 * TimeSpan.TicksPerSecond;

        Assert.False(identity.IsService(100));
    }

    [Fact]
    public void Without_a_running_service_no_process_is_accepted()
    {
        _current = null;
        var identity = Create();

        Assert.False(identity.IsService(0));
        Assert.False(identity.IsService(4));
    }

    [Fact]
    public void Running_service_is_found_without_admin_rights_and_unknown_is_not()
    {
        var processId = DnsServiceIdentity.QueryProcessId("Dnscache");

        Assert.NotNull(processId);
        using var process = Process.GetProcessById(processId.Value);
        Assert.Equal("svchost", process.ProcessName, ignoreCase: true);
        Assert.True(new DnsServiceIdentity().IsService(processId.Value));
        Assert.Null(DnsServiceIdentity.QueryProcessId($"OpenSentinel-{Guid.NewGuid():N}"));
    }

    private DnsServiceIdentity Create() => new(
        () =>
        {
            _queries++;
            return _current;
        },
        _clock);

    private sealed class Clock : TimeProvider
    {
        public long Ticks { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Ticks;
    }
}
