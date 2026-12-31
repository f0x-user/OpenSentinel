using System.Diagnostics.CodeAnalysis;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Ereignisse 3018 (Cachesuche) und 3020 (Netzantwort) von Microsoft-Windows-DNS-Client in Version
/// 1 und 2. Beide sind gleich aufgebaut: Zwischen Typ und Status stehen 8 Byte, die nicht verwendet werden.
/// Version 0 nennt den anfragenden Prozess nicht und gilt wie eine unbekannte Version als nicht lesbar.
/// </summary>
public static class DnsClientEventReader
{
    public static bool TryRead(
        int eventId,
        int version,
        ReadOnlySpan<byte> data,
        DateTime timestampUtc,
        int headerProcessId,
        [NotNullWhen(true)] out DnsAnswered? result)
    {
        result = null;
        if (eventId is not (3018 or 3020) || version is not (1 or 2) || !TryReadString(data, 0, out var name))
        {
            return false;
        }

        var type = (name.Length + 1) * 2;
        if (!TryReadString(data, type + 16, out var results))
        {
            return false;
        }

        var client = type + 16 + ((results.Length + 1) * 2);
        // Version 2 führt hinter der PID noch einen Zeiger.
        if (data.Length < client + (version == 2 ? 12 : 4))
        {
            return false;
        }

        result = new DnsAnswered(
            timestampUtc,
            headerProcessId,
            (int)ReadUInt32(data, client),
            name,
            ReadUInt32(data, type),
            ReadUInt32(data, type + 12),
            results);
        return true;
    }
}
