using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using OpenSentinel.Core.Activity;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Nutzdaten von Microsoft-Windows-Kernel-Network (Version 0, gepackt, little endian, Ports big
/// endian). Gelesen wird bis zum Quellport; die Felder danach werden nicht verwendet. Bei zu kurzen Daten,
/// unbekannter Ereignisnummer oder anderer Version wird <see langword="false"/> zurückgegeben.
/// </summary>
public static class KernelNetworkEventReader
{
    public static bool TryRead(
        int eventId, int version, ReadOnlySpan<byte> data, DateTime timestampUtc, [NotNullWhen(true)] out NetworkTraffic? result)
    {
        result = null;
        (NetworkOperation Operation, NetworkProtocol Protocol)? kind = eventId switch
        {
            10 or 26 => (NetworkOperation.Send, NetworkProtocol.Tcp),
            11 or 27 => (NetworkOperation.Receive, NetworkProtocol.Tcp),
            12 or 28 => (NetworkOperation.Connect, NetworkProtocol.Tcp),
            13 or 29 => (NetworkOperation.Disconnect, NetworkProtocol.Tcp),
            15 or 31 => (NetworkOperation.Accept, NetworkProtocol.Tcp),
            16 or 32 => (NetworkOperation.Reconnect, NetworkProtocol.Tcp),
            42 or 58 => (NetworkOperation.Send, NetworkProtocol.Udp),
            43 or 59 => (NetworkOperation.Receive, NetworkProtocol.Udp),
            _ => null,
        };
        var v6 = eventId is >= 26 and <= 32 or 58 or 59;
        var addressLength = v6 ? 16 : 4;
        var ports = 8 + (2 * addressLength);
        if (kind is not var (operation, protocol) || version != 0 || data.Length < ports + 4)
        {
            return false;
        }

        var destination = new IPAddress(data.Slice(8, addressLength));
        var source = new IPAddress(data.Slice(8 + addressLength, addressLength));
        int destinationPort = BinaryPrimitives.ReadUInt16BigEndian(data[ports..]);
        int sourcePort = BinaryPrimitives.ReadUInt16BigEndian(data[(ports + 2)..]);

        // Die Quelle ist die lokale Seite, nur beim Empfang über UDP ist sie die Gegenstelle.
        var swapped = protocol == NetworkProtocol.Udp && operation == NetworkOperation.Receive;
        result = new NetworkTraffic(
            timestampUtc,
            (int)ReadUInt32(data, 0),
            protocol,
            operation,
            swapped ? destination : source,
            swapped ? destinationPort : sourcePort,
            swapped ? source : destination,
            swapped ? sourcePort : destinationPort,
            ReadUInt32(data, 4));
        return true;
    }
}
