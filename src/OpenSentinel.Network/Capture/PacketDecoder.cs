using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using OpenSentinel.Core.Activity;

namespace OpenSentinel.Network.Capture;

/// <summary>Sicherungsschicht eines Adapters. <see cref="Null"/> ist der Loopback-Adapter von Npcap.</summary>
public enum LinkType
{
    Ethernet,
    Null,
    RawIp,
}

/// <summary>
/// Zerlegtes Paket. Die Nutzdaten werden nicht kopiert, nur ihre Lage in den Eingabebytes genannt, damit
/// ein ClientHello gelesen werden kann.
/// </summary>
public readonly record struct DecodedPacket(PacketRecord Record, uint TcpSequence, int PayloadOffset, int PayloadLength);

/// <summary>Liest die Kopfdaten eines Pakets. Die Eingabe gilt als feindlich.</summary>
public static class PacketDecoder
{
    private const int Tcp = 6;
    private const int Udp = 17;
    private const int DnsPort = 53;
    private const int MaxExtensionHeaders = 8;

    /// <param name="wireLength">Länge auf der Leitung; die Daten können gekürzt sein.</param>
    /// <returns><see langword="null"/> für alles, was nicht IP ist oder keinen vollständigen IP-Kopf hat.</returns>
    public static DecodedPacket? Decode(
        ReadOnlySpan<byte> data, int wireLength, LinkType linkType, DateTime timeUtc, IReadOnlySet<IPAddress> localAddresses)
    {
        ArgumentNullException.ThrowIfNull(localAddresses);

        var offset = IpOffset(data, linkType);
        if (offset < 0 || offset >= data.Length)
        {
            return null;
        }

        var ip = data[offset..];
        IPAddress source;
        IPAddress destination;
        int protocol;
        int header;
        int end;
        var laterFragment = false;
        if (ip[0] >> 4 == 4)
        {
            header = (ip[0] & 0x0F) * 4;
            if (header < 20 || ip.Length < header)
            {
                return null;
            }

            // 0 steht bei Segmentierung durch die Netzwerkkarte.
            int total = BinaryPrimitives.ReadUInt16BigEndian(ip[2..]);
            end = total == 0 ? ip.Length : Math.Clamp(total, header, ip.Length);
            laterFragment = (BinaryPrimitives.ReadUInt16BigEndian(ip[6..]) & 0x1FFF) != 0;
            protocol = ip[9];
            source = new IPAddress(ip.Slice(12, 4));
            destination = new IPAddress(ip.Slice(16, 4));
        }
        else if (ip[0] >> 4 == 6)
        {
            if (ip.Length < 40)
            {
                return null;
            }

            int payload = BinaryPrimitives.ReadUInt16BigEndian(ip[4..]);
            end = payload == 0 ? ip.Length : Math.Min(40 + payload, ip.Length);
            protocol = ip[6];
            header = 40;
            source = Normalize(new IPAddress(ip.Slice(8, 16)));
            destination = Normalize(new IPAddress(ip.Slice(24, 16)));
            for (var i = 0; i < MaxExtensionHeaders && !laterFragment; i++)
            {
                // Hop-by-Hop, Routing, Zieloptionen, Fragment, Authentisierung.
                if (protocol is not (0 or 43 or 60 or 44 or 51) || header + 8 > end)
                {
                    break;
                }

                var length = protocol switch
                {
                    44 => 8,
                    51 => (ip[header + 1] + 2) * 4,
                    _ => (ip[header + 1] + 1) * 8,
                };
                if (protocol == 44)
                {
                    laterFragment = (BinaryPrimitives.ReadUInt16BigEndian(ip[(header + 2)..]) & 0xFFF8) != 0;
                }

                protocol = ip[header];
                header += length;
            }
        }
        else
        {
            return null;
        }

        var sourcePort = 0;
        var destinationPort = 0;
        var flags = TcpControl.None;
        uint sequence = 0;
        var payloadStart = 0;
        var payloadLength = 0;
        var info = "";

        // Spätere Fragmente haben keinen Transportkopf.
        var transport = laterFragment || header >= end ? [] : ip[header..end];
        if (protocol is Tcp or Udp && transport.Length >= 4)
        {
            sourcePort = BinaryPrimitives.ReadUInt16BigEndian(transport);
            destinationPort = BinaryPrimitives.ReadUInt16BigEndian(transport[2..]);
            if (protocol == Tcp && transport.Length >= 14)
            {
                sequence = BinaryPrimitives.ReadUInt32BigEndian(transport[4..]);
                flags = (TcpControl)(transport[13] & 0x3F);
                var length = (transport[12] >> 4) * 4;
                if (length >= 20 && length < transport.Length)
                {
                    payloadStart = offset + header + length;
                    payloadLength = transport.Length - length;
                }
            }
            else if (protocol == Udp && transport.Length > 8)
            {
                int length = BinaryPrimitives.ReadUInt16BigEndian(transport[4..]);
                payloadStart = offset + header + 8;
                payloadLength = Math.Max(0, (length < 8 ? transport.Length : Math.Min(length, transport.Length)) - 8);
                if ((sourcePort == DnsPort || destinationPort == DnsPort)
                    && DnsMessageReader.TryRead(data.Slice(payloadStart, payloadLength), out var question))
                {
                    info = Describe(question);
                }
            }
        }

        var direction = IsLocal(source, localAddresses) ? ConnectionDirection.Outbound
            : IsLocal(destination, localAddresses) ? ConnectionDirection.Inbound
            : ConnectionDirection.Unknown;
        var inbound = direction == ConnectionDirection.Inbound;
        var record = new PacketRecord(
            timeUtc,
            direction,
            protocol,
            (inbound ? destination : source).ToString(),
            inbound ? destinationPort : sourcePort,
            (inbound ? source : destination).ToString(),
            inbound ? sourcePort : destinationPort,
            wireLength,
            flags,
            info);
        return new DecodedPacket(record, sequence, payloadStart, payloadLength);
    }

    /// <summary>Ohne IPv4-in-IPv6-Schreibweise und ohne Zone, wie bei den Verbindungen.</summary>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        var bytes = address.GetAddressBytes();
        return bytes.Length == 16 ? new IPAddress(bytes) : address;
    }

    private static bool IsLocal(IPAddress address, IReadOnlySet<IPAddress> localAddresses) =>
        IPAddress.IsLoopback(address) || localAddresses.Contains(address);

    // Beginn des IP-Kopfs oder -1.
    private static int IpOffset(ReadOnlySpan<byte> data, LinkType linkType)
    {
        switch (linkType)
        {
            case LinkType.Ethernet:
                var offset = 12;
                // Bis zu zwei VLAN-Kennungen.
                for (var i = 0; i < 2 && data.Length >= offset + 2
                    && BinaryPrimitives.ReadUInt16BigEndian(data[offset..]) is 0x8100 or 0x88A8; i++)
                {
                    offset += 4;
                }

                return data.Length >= offset + 2 && BinaryPrimitives.ReadUInt16BigEndian(data[offset..]) is 0x0800 or 0x86DD
                    ? offset + 2
                    : -1;
            case LinkType.Null:
                // Adressfamilie in Byte-Reihenfolge des Rechners: IPv4 oder eine der IPv6-Nummern.
                return data.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(data) is 2 or 23 or 24 or 28 or 30 ? 4 : -1;
            default:
                return 0;
        }
    }

    private static string Describe(DnsQuestion question)
    {
        if (question.IsResponse)
        {
            return $"DNS-Antwort {question.Name}";
        }

        var type = question.Type switch
        {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            64 => "SVCB",
            65 => "HTTPS",
            _ => "TYPE" + question.Type.ToString(CultureInfo.InvariantCulture),
        };
        return $"DNS {type} {question.Name}";
    }
}
