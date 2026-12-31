using Microsoft.Extensions.Logging.Abstractions;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Network;
using OpenSentinel.Processes;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

/// <summary>Verbindungen und DNS in der Verarbeitungskette ohne ETW.</summary>
public sealed class NetworkRecorderTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Later_states_hit_the_same_process_and_queries_are_counted_per_minute()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        var now = new DateTime(DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var connection = new NetworkConnection(
            5, null, now.AddSeconds(1), NetworkProtocol.Tcp, "127.0.0.1", 50_000, "127.0.0.1", 443, AttributionQuality.Exact,
            ConnectionDirection.Outbound, now.AddSeconds(1), now.AddSeconds(2), null, false, 10, 0, 1, 0, null);

        using (var store = _environment.OpenStore())
        {
            await using var inspector = new FileInspector();
            var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, NullLogger.Instance);
            recorder.Handle(new ProcessStarted(now, 5, 1, now, 0, null, 1, false, "", false), now);

            recorder.Handle(connection);
            recorder.Handle(connection with { BytesSent = 20, SendCount = 2 });
            recorder.Handle(connection with { LocalPort = 50_001, HostName = "vorher.example", HostNameUtc = now.AddSeconds(-1) });
            recorder.Handle(connection with { LocalPort = 50_002, HostName = "eigen.example", HostNameUtc = now.AddSeconds(1) });
            recorder.Handle(new DnsRecord(5, now.AddSeconds(1), "a.example", 1, 0, "1.2.3.4;"));
            recorder.Handle(new DnsRecord(5, now.AddSeconds(59), "a.example", 1, 0, "5.6.7.8;"));
            recorder.Handle(new DnsRecord(6, now, "a.example", 1, 0, ""));
            recorder.Flush();
            // Nach dem Prozessende: derselbe Prozess, weil die erste Zeit zählt.
            recorder.Handle(new ProcessStopped(now, 5, 1, now, now.AddSeconds(3), 0), now);
            recorder.Handle(connection with { BytesSent = 30, SendCount = 3, LastUtc = now.AddSeconds(30), EndedUtc = now.AddSeconds(30) });
            recorder.Flush();
        }

        using var result = _environment.OpenStore();
        var connections = result.ReadConnections();
        Assert.Equal([null, "eigen.example"], connections.Where(row => row.LocalPort > 50_000).OrderBy(row => row.LocalPort).Select(row => row.HostName));
        var stored = Assert.Single(connections, row => row.LocalPort == 50_000);
        Assert.Equal((30L, 3L, (DateTime?)now, AttributionQuality.Exact), (stored.BytesSent, stored.SendCount, stored.ProcessCreatedUtc, stored.Attribution));
        var queries = result.ReadDnsQueries();
        Assert.Equal(2, queries.Count);
        var counted = queries.Single(query => query.ProcessId == 5);
        Assert.Equal((2L, "5.6.7.8;", now, (DateTime?)now), (counted.Count, counted.Results, counted.MinuteUtc, counted.ProcessCreatedUtc));
        var unknown = queries.Single(query => query.ProcessId == 6);
        Assert.Equal((null, AttributionQuality.Unknown), (unknown.ProcessCreatedUtc, unknown.Attribution));
    }
}
