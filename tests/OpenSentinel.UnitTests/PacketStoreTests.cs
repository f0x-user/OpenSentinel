using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class PacketStoreTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Packet_and_flow_are_stored_completely_and_flows_are_added()
    {
        using var store = Open();
        var packet = new PacketRecord(
            Now, ConnectionDirection.Inbound, 6, "::1", 1, "2001:db8::1", 443, 1500, TcpControl.Syn | TcpControl.Ack, "TLS a (ALPN h2)");
        var flow = Flow(Now) with { ServerName = "a.example", Alpn = "h2", TlsVersion = 0x0304 };

        store.Save([], [], packets: [packet], packetFlows: [flow]);
        store.Save([], [], packetFlows: [Flow(Now), Flow(Now.AddMinutes(1))]);

        Assert.Equal(packet, Assert.Single(store.ReadPackets()));
        var rows = store.ReadPacketFlows();
        Assert.Equal(2, rows.Count);
        Assert.Equal(
            flow with
            {
                PacketsSent = 2,
                PacketsReceived = 4,
                BytesSent = 6,
                BytesReceived = 8,
                SynCount = 10,
                FinCount = 12,
                RstCount = 14,
            },
            rows[0]);
    }

    [Fact]
    public void Retention_of_packets_is_given_in_hours()
    {
        var time = new FixedTime(Now);
        using var store = new ProcessStore(_temp.Path, 100 * 1024 * 1024, 7, time, packetRetentionHours: 2);
        store.Save([], [], packets: [Packet(Now), Packet(Now.AddHours(-1))], packetFlows: [Flow(Now.AddHours(-1))]);

        // Eine Minute und eine Sekunde später, ohne die stündliche Aufbewahrung der übrigen Daten.
        time.Now = Now.AddHours(1).AddSeconds(1);
        store.ApplyRetention(Now);
        time.Now = Now.AddHours(1).AddMinutes(2);
        store.Save([], [new MonitoringGap(Now, GapKind.ReadError, 1, OpenSentinel.Core.Text.LocalText.Literal("x"))]);

        Assert.Equal(Now, Assert.Single(store.ReadPackets()).TimeUtc);
        Assert.Empty(store.ReadPacketFlows());
    }

    [Fact]
    public void Configured_hours_reach_the_store()
    {
        var options = new OpenSentinel.Core.Configuration.StorageOptions { PacketCaptureRetentionHours = 3 };
        using var store = new ProcessStore(_temp.Path, options, new FixedTime(Now));
        store.Save([], [], packets: [Packet(Now.AddHours(-4)), Packet(Now.AddHours(-2))]);

        store.ApplyRetention(Now);

        Assert.Equal(Now.AddHours(-2), Assert.Single(store.ReadPackets()).TimeUtc);
    }

    [Fact]
    public void Row_limit_removes_the_oldest_packets()
    {
        using var store = new ProcessStore(_temp.Path, 100 * 1024 * 1024, 100_000, TimeProvider.System, 24, maxPacketRows: 100);

        for (var batch = 0; batch < 4; batch++)
        {
            store.Save([], [], packets: [.. Enumerable.Range(0, 60).Select(i => Packet(DateTime.UtcNow, (batch * 60) + i))]);
        }

        var ports = store.ReadPackets().Select(packet => packet.LocalPort).Order().ToList();
        Assert.Equal(Enumerable.Range(140, 100), ports);
    }

    [Fact]
    public void Size_limit_removes_packets_above_their_share_before_anything_else()
    {
        const long limit = 2 * 1024 * 1024;
        using var store = new ProcessStore(_temp.Path, limit, 100_000, TimeProvider.System);
        var old = Now.AddYears(-1);
        store.Save(
            [new ProcessInfo { Key = new ProcessKey(1, old), EndedUtc = old }],
            [],
            dns: [new DnsQuery(1, old, old, "a.example", 1, 0, AttributionQuality.Exact, "", 1)]);

        for (var batch = 0; batch < 8; batch++)
        {
            store.Save([], [], packets: [.. Enumerable.Range(0, 3000).Select(i => Packet(DateTime.UtcNow, i) with { Info = new string('x', 100) })]);

            var size = new DirectoryInfo(_temp.Path).GetFiles()
                .Where(file => !file.Name.EndsWith("-shm", StringComparison.Ordinal))
                .Sum(file => file.Length);
            Assert.True(size <= limit, $"Stapel {batch}: {size} Byte");
        }

        Assert.Single(store.ReadProcesses());
        Assert.Single(store.ReadDnsQueries());
        Assert.NotEmpty(store.ReadPackets());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(250)]
    public void Full_database_keeps_packets_and_flows_within_their_share(int nameLength)
    {
        const long limit = 20 * 1024 * 1024;
        const int perBatch = 500;
        using var store = new ProcessStore(_temp.Path, limit, 100_000, new FixedTime(Now));
        for (var batch = 0; batch < 120; batch++)
        {
            var time = Now.AddMinutes(batch - 120);
            store.Save(
                [],
                [],
                dns: [.. Enumerable.Range(0, perBatch).Select(i => new DnsQuery(1, time, time, $"{batch}-{i}." + new string('x', 200), 1, 0, AttributionQuality.Exact, "", 1))],
                packets: [.. Enumerable.Range(0, perBatch).Select(i => Packet(time, i) with { Info = new string('n', nameLength) })],
                packetFlows: [.. Enumerable.Range(0, 20).Select(i => Flow(time, i))]);
        }

        // Ältere Ereignisse sind gewichen, der Mitschnitt behält die neuesten Einträge bis zu seinem Anteil.
        Assert.Contains(store.ReadGaps(), gap => gap.Kind == GapKind.DataArchived);
        var packets = store.ReadPackets();
        var flows = store.ReadPacketFlows();
        Assert.Equal(Now.AddMinutes(-1), packets[^1].TimeUtc);
        // Flüsse sind klein und bleiben ganz, auch wenn Pakete weichen.
        Assert.Equal(120 * 20, flows.Count);
        Assert.InRange(packets.Count, perBatch, (119 * perBatch) - 1);
        // Verdrängt wird nur, wenn Platz fehlt. Bis dahin darf der Anteil von einem Zehntel leicht überschritten sein.
        Assert.InRange((packets.Count * (200L + nameLength)) + (flows.Count * 300L), limit / 20, limit / 8);
        Assert.Contains(store.ReadDnsQueries(), query => query.Name.StartsWith("119-", StringComparison.Ordinal));
    }

    [Fact]
    public void Packets_and_flows_are_linked_to_the_process_by_endpoints_and_time()
    {
        using var store = Open();
        var created = Now.AddHours(-1);
        var key = new ProcessKey(5, created);
        store.Save(
            [],
            [],
            connections:
            [
                Connection(5, created, Now.AddMinutes(10), Now.AddMinutes(12)),
                // Zweite Zeile derselben Endpunkte: ein Paket darf nicht doppelt erscheinen.
                Connection(5, created, Now.AddMinutes(11), Now.AddMinutes(12)),
                // Fremder Prozess mit demselben Port zu anderer Zeit.
                Connection(6, created, Now.AddMinutes(30), Now.AddMinutes(31)),
            ],
            packets:
            [
                Packet(Now.AddMinutes(9)),
                Packet(Now.AddMinutes(11)),
                Packet(Now.AddMinutes(13)),
                Packet(Now.AddMinutes(8)),
                Packet(Now.AddMinutes(14)),
                Packet(Now.AddMinutes(30)),
                Packet(Now.AddMinutes(11), 1001),
                Packet(Now.AddMinutes(11)) with { Protocol = 17 },
                Packet(Now.AddMinutes(11)) with { RemoteAddress = "10.0.0.2" },
            ],
            packetFlows: [Flow(Now.AddMinutes(9)), Flow(Now.AddMinutes(12)), Flow(Now.AddMinutes(30)), Flow(Now.AddMinutes(7))]);

        var packets = store.ReadPackets(key, Now, Now.AddHours(1));
        var flows = store.ReadPacketFlows(key, Now, Now.AddHours(1));

        Assert.Equal(
            [Now.AddMinutes(9), Now.AddMinutes(11), Now.AddMinutes(13)], packets.Select(packet => packet.Item.TimeUtc));
        Assert.All(packets, packet => Assert.Equal(AttributionQuality.Inferred, packet.Attribution));
        Assert.Equal([Now.AddMinutes(9), Now.AddMinutes(12)], flows.Select(flow => flow.Item.MinuteUtc));
        Assert.All(flows, flow => Assert.Equal(AttributionQuality.Inferred, flow.Attribution));
        Assert.Equal(Now.AddMinutes(30), Assert.Single(store.ReadPackets(new ProcessKey(6, created), Now, Now.AddHours(1))).Item.TimeUtc);
        Assert.Equal(Now.AddMinutes(11), Assert.Single(store.ReadPackets(key, Now.AddMinutes(10), Now.AddMinutes(12))).Item.TimeUtc);
        Assert.Empty(store.ReadPackets(new ProcessKey(5, Now), Now, Now.AddHours(1)));
    }

    private ProcessStore Open() => new(_temp.Path, 100 * 1024 * 1024, 100_000, new FixedTime(Now), packetRetentionHours: 24);

    private static PacketRecord Packet(DateTime time, int localPort = 1000) =>
        new(time, ConnectionDirection.Outbound, 6, "10.0.0.1", localPort, "10.0.0.9", 443, 60, TcpControl.Ack, "");

    private static PacketFlow Flow(DateTime minute, int localPort = 1000) =>
        new(minute, 6, "10.0.0.1", localPort, "10.0.0.9", 443, 1, 2, 3, 4, 5, 6, 7, null, null, null);

    private static NetworkConnection Connection(int processId, DateTime created, DateTime first, DateTime last) => new(
        processId, created, first, NetworkProtocol.Tcp, "10.0.0.1", 1000, "10.0.0.9", 443, AttributionQuality.Exact,
        ConnectionDirection.Outbound, first, last, last, false, 1, 1, 1, 1, null);

    private sealed class FixedTime(DateTime now) : TimeProvider
    {
        public DateTime Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
