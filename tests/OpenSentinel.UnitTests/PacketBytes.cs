using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace OpenSentinel.UnitTests;

/// <summary>Baut Pakete, DNS-Nachrichten und ClientHello von Hand. Auch in den Integrationstests verwendet.</summary>
internal static class PacketBytes
{
    public static byte[] Ethernet(byte[] ip, int? vlan = null)
    {
        var type = ip[0] >> 4 == 4 ? 0x0800 : 0x86DD;
        return vlan is { } tag
            ? [.. new byte[12], .. U16(0x8100), .. U16(tag), .. U16(type), .. ip]
            : [.. new byte[12], .. U16(type), .. ip];
    }

    public static byte[] Null(byte[] ip) => [(byte)(ip[0] >> 4 == 4 ? 2 : 23), 0, 0, 0, .. ip];

    public static byte[] Ipv4(string source, string destination, int protocol, byte[] payload, int fragmentOffset = 0) =>
    [
        0x45, 0, .. U16(20 + payload.Length), 0, 1, .. U16(fragmentOffset), 64, (byte)protocol, 0, 0,
        .. IPAddress.Parse(source).GetAddressBytes(), .. IPAddress.Parse(destination).GetAddressBytes(), .. payload,
    ];

    public static byte[] Ipv6(string source, string destination, int nextHeader, byte[] payload) =>
    [
        0x60, 0, 0, 0, .. U16(payload.Length), (byte)nextHeader, 64,
        .. IPAddress.Parse(source).GetAddressBytes(), .. IPAddress.Parse(destination).GetAddressBytes(), .. payload,
    ];

    public static byte[] Tcp(int source, int destination, byte[]? payload = null, byte flags = 0x18, uint sequence = 1000) =>
    [
        .. U16(source), .. U16(destination), .. U32(sequence), 0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0,
        .. payload ?? [],
    ];

    public static byte[] Udp(int source, int destination, byte[] payload) =>
        [.. U16(source), .. U16(destination), .. U16(8 + payload.Length), 0, 0, .. payload];

    public static byte[] Dns(string name, int type, bool response = false)
    {
        var bytes = new List<byte> { 0, 1, (byte)(response ? 0x81 : 1), 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(Encoding.ASCII.GetBytes(label));
        }

        bytes.Add(0);
        bytes.AddRange(U16(type));
        bytes.AddRange(U16(1));
        return [.. bytes];
    }

    /// <summary>ClientHello samt TLS-Record. <paramref name="padding"/> vergrößert es wie ein großer Schlüssel.</summary>
    public static byte[] ClientHello(string? serverName, string[]? alpn = null, int[]? versions = null, int padding = 0) =>
        Records(Handshake(serverName, alpn, versions, padding));

    /// <summary>Verteilt eine Handshake-Nachricht auf TLS-Records dieser Größe.</summary>
    public static byte[] Records(byte[] handshake, int size = 16_384) =>
        [.. handshake.Chunk(size).SelectMany(chunk => (byte[])[0x16, 3, 1, .. U16(chunk.Length), .. chunk])];

    public static byte[] Handshake(string? serverName, string[]? alpn = null, int[]? versions = null, int padding = 0)
    {
        var extensions = new List<byte>();
        // Platzhalter (GREASE), den Browser mitsenden.
        Extension(0x0a0a, []);
        if (serverName is not null)
        {
            var name = Encoding.Latin1.GetBytes(serverName);
            Extension(0, [.. U16(name.Length + 3), 0, .. U16(name.Length), .. name]);
        }

        if (alpn is not null)
        {
            var list = alpn.SelectMany(entry => (byte[])[(byte)entry.Length, .. Encoding.ASCII.GetBytes(entry)]).ToArray();
            Extension(16, [.. U16(list.Length), .. list]);
        }

        if (versions is not null)
        {
            Extension(43, [(byte)(versions.Length * 2), .. versions.SelectMany(U16)]);
        }

        if (padding > 0)
        {
            Extension(21, new byte[padding]);
        }

        byte[] body =
        [
            3, 3, .. new byte[32], 32, .. new byte[32], 0, 2, 0x13, 0x01, 1, 0,
            .. U16(extensions.Count), .. extensions,
        ];
        return [1, 0, .. U16(body.Length), .. body];

        void Extension(int type, byte[] content) => extensions.AddRange((byte[])[.. U16(type), .. U16(content.Length), .. content]);
    }

    private static byte[] U16(int value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, (ushort)value);
        return bytes;
    }

    private static byte[] U32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }
}
