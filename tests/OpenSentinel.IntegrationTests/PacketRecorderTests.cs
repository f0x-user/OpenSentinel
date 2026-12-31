using Microsoft.Extensions.Logging.Abstractions;
using OpenSentinel.Core.Activity;
using OpenSentinel.Processes;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

/// <summary>Pakete und Flüsse in der Verarbeitungskette ohne Npcap.</summary>
public sealed class PacketRecorderTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Packets_and_flow_parts_are_saved_once()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        var now = new DateTime(DateTime.UtcNow.Ticks / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var packet = new PacketRecord(
            now, ConnectionDirection.Outbound, 6, "10.0.0.1", 50_000, "10.0.0.2", 443, 60, TcpControl.Syn, "");
        var flow = new PacketFlow(now, 6, "10.0.0.1", 50_000, "10.0.0.2", 443, 1, 0, 60, 0, 1, 0, 0, null, null, null);

        using (var store = _environment.OpenStore())
        {
            await using var inspector = new FileInspector();
            var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, NullLogger.Instance);
            recorder.Handle(packet);
            recorder.Handle(flow);
            recorder.FlushIfDue(now);
            recorder.Handle(flow);
            Assert.True(recorder.Flush());
            Assert.True(recorder.Flush());
        }

        using var result = _environment.OpenStore();
        Assert.Equal(packet, Assert.Single(result.ReadPackets()));
        Assert.Equal(flow with { PacketsSent = 2, BytesSent = 120, SynCount = 2 }, Assert.Single(result.ReadPacketFlows()));
    }
}
