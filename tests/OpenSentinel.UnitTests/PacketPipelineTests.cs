using System.Net;
using OpenSentinel.Core.Activity;
using OpenSentinel.Network.Capture;
using static OpenSentinel.UnitTests.PacketBytes;

namespace OpenSentinel.UnitTests;

public class PacketPipelineTests
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 30, DateTimeKind.Utc);
    private static readonly HashSet<IPAddress> Local = [IPAddress.Parse("192.168.1.2")];

    private readonly List<PacketRecord> _packets = [];

    [Fact]
    public void Flow_counts_both_directions_and_control_flags_per_minute()
    {
        var pipeline = new PacketPipeline(_packets.Add);
        var syn = Ipv4("192.168.1.2", "8.8.8.8", 6, Tcp(50_000, 80, flags: 0x02));
        var reply = Ipv4("8.8.8.8", "192.168.1.2", 6, Tcp(80, 50_000, [1, 2], flags: 0x11));
        var reset = Ipv4("8.8.8.8", "192.168.1.2", 6, Tcp(80, 50_000, flags: 0x04));

        Process(pipeline, syn, Now);
        Process(pipeline, reply, Now);
        Process(pipeline, reset, Now);
        Process(pipeline, syn, Now.AddMinutes(1));

        var flows = pipeline.TakeFlows().OrderBy(flow => flow.MinuteUtc).ToList();
        Assert.Equal(
            new PacketFlow(
                Now.AddSeconds(-30), 6, "192.168.1.2", 50_000, "8.8.8.8", 80, 1, 2, syn.Length, reply.Length + reset.Length,
                1, 1, 1, null, null, null),
            flows[0]);
        Assert.Equal((2, Now.AddSeconds(30)), (flows.Count, flows[1].MinuteUtc));
        Assert.Equal(4, _packets.Count);
        Assert.Empty(pipeline.TakeFlows());
    }

    [Fact]
    public void Split_hello_names_the_flow_and_the_completing_packet()
    {
        var pipeline = new PacketPipeline(_packets.Add);
        var hello = ClientHello("a.example", ["h2"], [0x0304], padding: 1800);

        Process(pipeline, Segment(hello[..1400], 1), Now);
        Process(pipeline, Segment(hello[1400..], 1401), Now);

        Assert.Equal(["", "TLS a.example (ALPN h2)"], _packets.Select(packet => packet.Info));
        var flow = Assert.Single(pipeline.TakeFlows());
        Assert.Equal(("a.example", "h2", 0x0304, 2L), (flow.ServerName, flow.Alpn, flow.TlsVersion, flow.PacketsSent));

        static byte[] Segment(byte[] payload, uint sequence) =>
            Ipv4("192.168.1.2", "8.8.8.8", 6, Tcp(50_000, 443, payload, sequence: sequence));
    }

    [Fact]
    public void Info_is_limited_to_512_characters()
    {
        var pipeline = new PacketPipeline(_packets.Add);
        var protocols = Enumerable.Repeat(new string('p', 100), 5).ToArray();

        Process(pipeline, Ipv4("192.168.1.2", "8.8.8.8", 6, Tcp(1, 443, ClientHello(new string('a', 255), protocols))), Now);

        Assert.InRange(Assert.Single(_packets).Info.Length, 400, 512);
    }

    [Fact]
    public void Only_2000_packets_per_second_are_passed_on_but_flows_count_all()
    {
        var pipeline = new PacketPipeline(_packets.Add);
        var data = Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1, 2, [0]));

        for (var i = 0; i < 2500; i++)
        {
            Process(pipeline, data, Now.AddMilliseconds(i % 900));
        }

        Assert.Equal((PacketPipeline.MaxPacketsPerSecond, 500L), (_packets.Count, pipeline.Suppressed));
        // Eine Flut verdeckt keine Namen.
        Process(pipeline, Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1, 53, Dns("a.example", 1))), Now.AddMilliseconds(900));
        Assert.Equal("DNS A a.example", _packets[^1].Info);
        // Die nächste Sekunde beginnt neu; ein leicht älterer Zeitstempel setzt nichts zurück.
        Process(pipeline, data, Now.AddSeconds(1));
        Process(pipeline, data, Now);
        Assert.Equal(2003, _packets.Count);
        Assert.Equal(2503, pipeline.TakeFlows().Sum(flow => flow.PacketsSent));
    }

    [Fact]
    public void Full_flow_table_still_counts_every_packet()
    {
        var pipeline = new PacketPipeline(_ => { }, maxFlows: 3);

        for (var port = 1; port <= 10; port++)
        {
            Process(pipeline, Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(port, 53, [0])), Now);
        }

        var flows = pipeline.TakeFlows();
        Assert.Equal(4, flows.Count);
        Assert.Equal(10, flows.Sum(flow => flow.PacketsSent));
        Assert.Equal(7, Assert.Single(flows, flow => flow.LocalAddress.Length == 0).PacketsSent);
    }

    [Fact]
    public void Exceptions_are_caught_and_counted()
    {
        var pipeline = new PacketPipeline(_ => throw new InvalidOperationException("Empfänger defekt"));

        Process(pipeline, Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1, 2, [0])), Now);

        Assert.Equal(1, pipeline.Errors);
    }

    private static void Process(PacketPipeline pipeline, byte[] data, DateTime time) =>
        pipeline.Process(data, data.Length, LinkType.RawIp, time, Local);
}
