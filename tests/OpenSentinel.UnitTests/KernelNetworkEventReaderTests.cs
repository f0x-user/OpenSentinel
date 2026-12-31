using System.Net;
using OpenSentinel.Core.Activity;
using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class KernelNetworkEventReaderTests
{
    private const int LocalPort = 50_000, RemotePort = 443;
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    public static TheoryData<int, NetworkProtocol, NetworkOperation, bool> Events => new()
    {
        { 10, NetworkProtocol.Tcp, NetworkOperation.Send, false },
        { 11, NetworkProtocol.Tcp, NetworkOperation.Receive, false },
        { 12, NetworkProtocol.Tcp, NetworkOperation.Connect, false },
        { 13, NetworkProtocol.Tcp, NetworkOperation.Disconnect, false },
        { 15, NetworkProtocol.Tcp, NetworkOperation.Accept, false },
        { 16, NetworkProtocol.Tcp, NetworkOperation.Reconnect, false },
        { 42, NetworkProtocol.Udp, NetworkOperation.Send, false },
        { 43, NetworkProtocol.Udp, NetworkOperation.Receive, false },
        { 26, NetworkProtocol.Tcp, NetworkOperation.Send, true },
        { 27, NetworkProtocol.Tcp, NetworkOperation.Receive, true },
        { 28, NetworkProtocol.Tcp, NetworkOperation.Connect, true },
        { 29, NetworkProtocol.Tcp, NetworkOperation.Disconnect, true },
        { 31, NetworkProtocol.Tcp, NetworkOperation.Accept, true },
        { 32, NetworkProtocol.Tcp, NetworkOperation.Reconnect, true },
        { 58, NetworkProtocol.Udp, NetworkOperation.Send, true },
        { 59, NetworkProtocol.Udp, NetworkOperation.Receive, true },
    };

    [Theory]
    [MemberData(nameof(Events))]
    public void Every_event_is_read_with_local_and_remote_side(int eventId, NetworkProtocol protocol, NetworkOperation operation, bool v6)
    {
        var local = IPAddress.Parse(v6 ? "fe80::1:2" : "192.168.1.10");
        var remote = IPAddress.Parse(v6 ? "2606:4700::6810:84e5" : "104.20.23.154");

        // Beim Empfang über UDP ist die Quelle die Gegenstelle.
        var data = eventId is 43 or 59 ? Build(remote, RemotePort, local, LocalPort) : Build(local, LocalPort, remote, RemotePort);

        Assert.Equal(
            new NetworkTraffic(Time, 1234, protocol, operation, local, LocalPort, remote, RemotePort, 777),
            Read(eventId, 0, data));
    }

    [Theory]
    [MemberData(nameof(Events))]
    public void Every_truncated_length_is_rejected(int eventId, NetworkProtocol protocol, NetworkOperation operation, bool v6)
    {
        var address = v6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        var data = Build(address, 1, address, 2);
        var needed = v6 ? 44 : 20;

        for (var length = 0; length < needed; length++)
        {
            Assert.Null(Read(eventId, 0, data[..length]));
        }

        var read = Read(eventId, 0, data[..needed]);
        Assert.Equal((protocol, operation), (read!.Protocol, read.Operation));
    }

    [Fact]
    public void Ports_are_big_endian_and_addresses_in_network_order()
    {
        var data = new EventBytes().U32(7, 0).Bytes(10, 0, 0, 2, 10, 0, 0, 1).Bytes(0x01, 0xBB, 0xC3, 0x50).ToArray();

        var read = Read(10, 0, data)!;

        Assert.Equal(("10.0.0.1", 50_000, "10.0.0.2", 443), (read.LocalAddress.ToString(), read.LocalPort, read.RemoteAddress.ToString(), read.RemotePort));
    }

    [Theory]
    [InlineData(14, 0)]
    [InlineData(17, 0)]
    [InlineData(18, 0)]
    [InlineData(30, 0)]
    [InlineData(34, 0)]
    [InlineData(49, 0)]
    [InlineData(10, 1)]
    public void Other_events_and_versions_are_rejected(int eventId, int version) =>
        Assert.Null(Read(eventId, version, new byte[128]));

    private static NetworkTraffic? Read(int eventId, int version, byte[] data) =>
        KernelNetworkEventReader.TryRead(eventId, version, data, Time, out var result) ? result : null;

    // PID, Größe, Ziel, Quelle, Zielport, Quellport und dahinter weitere Felder.
    private static byte[] Build(IPAddress source, int sourcePort, IPAddress destination, int destinationPort) => new EventBytes()
        .U32(1234, 777)
        .Bytes(destination.GetAddressBytes())
        .Bytes(source.GetAddressBytes())
        .Bytes((byte)(destinationPort >> 8), (byte)destinationPort, (byte)(sourcePort >> 8), (byte)sourcePort)
        .U32(0, 0)
        .ToArray();
}
