using System.Net;
using OpenSentinel.Core.Activity;
using OpenSentinel.Network.Capture;
using static OpenSentinel.UnitTests.PacketBytes;

namespace OpenSentinel.UnitTests;

public class PacketDecoderTests
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly HashSet<IPAddress> Local = [IPAddress.Parse("192.168.1.2"), IPAddress.Parse("2001:db8::2")];

    [Theory]
    [InlineData(LinkType.Ethernet)]
    [InlineData(LinkType.Null)]
    [InlineData(LinkType.RawIp)]
    public void Tcp_over_ipv4_and_ipv6_is_read_on_every_link_type(LinkType linkType)
    {
        foreach (var (ip, local, remote) in new[]
        {
            (Ipv4("192.168.1.2", "93.184.216.34", 6, Tcp(50_000, 443, [1, 2, 3], 0x12, 77)), "192.168.1.2", "93.184.216.34"),
            (Ipv6("2001:db8::2", "2001:db8::99", 6, Tcp(50_000, 443, [1, 2, 3], 0x12, 77)), "2001:db8::2", "2001:db8::99"),
        })
        {
            var data = Frame(linkType, ip);

            var packet = Decode(data, linkType, 9999)!.Value;

            Assert.Equal(
                new PacketRecord(
                    Now, ConnectionDirection.Outbound, 6, local, 50_000, remote, 443, 9999, TcpControl.Syn | TcpControl.Ack, ""),
                packet.Record);
            Assert.Equal(77u, packet.TcpSequence);
            Assert.Equal([1, 2, 3], data.AsSpan(packet.PayloadOffset, packet.PayloadLength).ToArray());
        }
    }

    [Fact]
    public void Vlan_tag_is_skipped()
    {
        var packet = Decode(Ethernet(Ipv4("192.168.1.2", "10.0.0.1", 17, Udp(1, 2, [])), vlan: 5), LinkType.Ethernet);

        Assert.Equal(("10.0.0.1", 2), (packet!.Value.Record.RemoteAddress, packet.Value.Record.RemotePort));
    }

    [Theory]
    [InlineData("192.168.1.2", "8.8.8.8", ConnectionDirection.Outbound, "192.168.1.2", 1111, "8.8.8.8", 2222)]
    [InlineData("8.8.8.8", "192.168.1.2", ConnectionDirection.Inbound, "192.168.1.2", 2222, "8.8.8.8", 1111)]
    [InlineData("8.8.8.8", "224.0.0.251", ConnectionDirection.Unknown, "8.8.8.8", 1111, "224.0.0.251", 2222)]
    [InlineData("127.0.0.1", "127.0.0.1", ConnectionDirection.Outbound, "127.0.0.1", 1111, "127.0.0.1", 2222)]
    public void Direction_follows_the_local_addresses(
        string source, string destination, ConnectionDirection direction, string local, int localPort, string remote, int remotePort)
    {
        var record = Decode(Ipv4(source, destination, 17, Udp(1111, 2222, [1])), LinkType.RawIp)!.Value.Record;

        Assert.Equal(
            (direction, local, localPort, remote, remotePort),
            (record.Direction, record.LocalAddress, record.LocalPort, record.RemoteAddress, record.RemotePort));
    }

    [Theory]
    [InlineData(1, "8.8.8.8", "192.168.1.2")]
    [InlineData(47, "8.8.8.8", "192.168.1.2")]
    [InlineData(58, "2001:db8::99", "2001:db8::2")]
    public void Other_protocols_keep_only_the_number(int protocol, string source, string destination)
    {
        byte[] payload = [8, 0, 1, 2, 3, 4, 5, 6];
        var ip = source.Contains(':') ? Ipv6(source, destination, protocol, payload) : Ipv4(source, destination, protocol, payload);

        var record = Decode(ip, LinkType.RawIp)!.Value.Record;

        Assert.Equal((protocol, 0, 0, TcpControl.None, ""), (record.Protocol, record.LocalPort, record.RemotePort, record.Flags, record.Info));
        Assert.Equal(ConnectionDirection.Inbound, record.Direction);
    }

    [Fact]
    public void Later_fragments_have_no_ports_and_first_fragments_keep_them()
    {
        var first = Decode(Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1111, 2222, [1]), fragmentOffset: 0x2000), LinkType.RawIp);
        var later = Decode(Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1111, 2222, [1]), fragmentOffset: 100), LinkType.RawIp);
        // IPv6-Fragmentkopf mit Versatz 0 und mit Versatz 8.
        byte[] head = [17, 0, 0, 1, 0, 0, 0, 1];
        byte[] tail = [17, 0, 0, 8, 0, 0, 0, 1];
        var v6First = Decode(Ipv6("2001:db8::2", "2001:db8::9", 44, [.. head, .. Udp(1111, 2222, [1])]), LinkType.RawIp);
        var v6Later = Decode(Ipv6("2001:db8::2", "2001:db8::9", 44, [.. tail, .. Udp(1111, 2222, [1])]), LinkType.RawIp);

        Assert.Equal(1111, first!.Value.Record.LocalPort);
        Assert.Equal((17, 0, 0), (later!.Value.Record.Protocol, later.Value.Record.LocalPort, later.Value.PayloadLength));
        Assert.Equal((17, 1111), (v6First!.Value.Record.Protocol, v6First.Value.Record.LocalPort));
        Assert.Equal((17, 0), (v6Later!.Value.Record.Protocol, v6Later.Value.Record.LocalPort));
    }

    [Fact]
    public void Ipv6_extension_headers_are_skipped()
    {
        byte[] hopByHop = [60, 0, 0, 0, 0, 0, 0, 0];
        byte[] options = [6, 0, 0, 0, 0, 0, 0, 0];

        var record = Decode(
            Ipv6("2001:db8::2", "2001:db8::9", 0, [.. hopByHop, .. options, .. Tcp(1111, 80)]), LinkType.RawIp)!.Value.Record;

        Assert.Equal((6, 1111, 80), (record.Protocol, record.LocalPort, record.RemotePort));
    }

    [Fact]
    public void Ethernet_padding_is_not_payload()
    {
        byte[] data = [.. Ethernet(Ipv4("192.168.1.2", "8.8.8.8", 6, Tcp(1, 2, flags: 0x10))), 0, 0, 0, 0, 0, 0];

        Assert.Equal(0, Decode(data, LinkType.Ethernet)!.Value.PayloadLength);
    }

    [Theory]
    [InlineData(false, "DNS A a.example")]
    [InlineData(true, "DNS-Antwort a.example")]
    public void Dns_names_the_first_question(bool response, string info)
    {
        var (source, destination) = response ? (53, 50_000) : (50_000, 53);

        var record = Decode(
            Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(source, destination, Dns("a.example", 1, response))), LinkType.RawIp)!.Value.Record;

        Assert.Equal(info, record.Info);
    }

    [Theory]
    [InlineData(28, "DNS AAAA a.example")]
    [InlineData(65, "DNS HTTPS a.example")]
    [InlineData(999, "DNS TYPE999 a.example")]
    public void Dns_type_is_named(int type, string info) =>
        Assert.Equal(
            info,
            Decode(Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(50_000, 53, Dns("a.example", type))), LinkType.RawIp)!.Value.Record.Info);

    [Fact]
    public void Dns_on_another_port_is_not_read() =>
        Assert.Equal(
            "",
            Decode(Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(50_000, 5353, Dns("a.example", 1))), LinkType.RawIp)!.Value.Record.Info);

    [Fact]
    public void Non_ip_frames_are_ignored()
    {
        byte[] arp = [.. new byte[12], 0x08, 0x06, .. new byte[28]];

        Assert.Null(Decode(arp, LinkType.Ethernet));
        Assert.Null(Decode([7, 0, 0, 0, .. new byte[30]], LinkType.Null));
        Assert.Null(Decode([0x10, .. new byte[30]], LinkType.RawIp));
    }

    [Theory]
    [InlineData(LinkType.Ethernet)]
    [InlineData(LinkType.Null)]
    [InlineData(LinkType.RawIp)]
    public void Every_truncated_length_is_handled(LinkType linkType)
    {
        byte[][] packets =
        [
            Ipv4("192.168.1.2", "8.8.8.8", 6, Tcp(1, 2, [1, 2, 3])),
            Ipv4("192.168.1.2", "8.8.8.8", 17, Udp(1, 53, Dns("a.example", 1))),
            Ipv6("2001:db8::2", "2001:db8::9", 0, [6, 0, 0, 0, 0, 0, 0, 0, .. Tcp(1, 2, [1])]),
        ];

        foreach (var data in packets.Select(ip => Frame(linkType, ip)))
        {
            for (var length = 0; length <= data.Length; length++)
            {
                var packet = Decode(data[..length], linkType);
                if (packet is { PayloadLength: > 0 } decoded)
                {
                    Assert.True(decoded.PayloadOffset + decoded.PayloadLength <= length);
                }
            }
        }
    }

    [Fact]
    public void Random_packets_never_let_an_exception_out()
    {
        var random = new Random(4711);
        var pipeline = new PacketPipeline(_ => { });
        for (var i = 0; i < 10_000; i++)
        {
            var data = new byte[random.Next(0, 200)];
            random.NextBytes(data);
            // Die Hälfte sieht wie IP aus, sonst wird kaum etwas zerlegt.
            if (i % 2 == 0 && data.Length > 40)
            {
                data[0] = (byte)(i % 4 == 0 ? 0x45 : 0x60);
                data[i % 4 == 0 ? 9 : 6] = (byte)new[] { 6, 17, 0, 44, 51 }[random.Next(5)];
            }

            foreach (var linkType in Enum.GetValues<LinkType>())
            {
                Decode(data, linkType);
                pipeline.Process(data, data.Length, linkType, Now, Local);
            }
        }

        Assert.Equal(0, pipeline.Errors);
    }

    [Fact]
    public void Mapped_and_scoped_addresses_are_normalized()
    {
        Assert.Equal("10.0.0.1", PacketDecoder.Normalize(IPAddress.Parse("::ffff:10.0.0.1")).ToString());
        Assert.Equal("fe80::1", PacketDecoder.Normalize(IPAddress.Parse("fe80::1%12")).ToString());
    }

    private static byte[] Frame(LinkType linkType, byte[] ip) => linkType switch
    {
        LinkType.Ethernet => Ethernet(ip),
        LinkType.Null => Null(ip),
        _ => ip,
    };

    private static DecodedPacket? Decode(byte[] data, LinkType linkType, int? wireLength = null) =>
        PacketDecoder.Decode(data, wireLength ?? data.Length, linkType, Now, Local);
}
