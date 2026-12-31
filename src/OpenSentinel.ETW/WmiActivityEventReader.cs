using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Eine WMI-Operation eines Clients. <see cref="Operation"/> enthält den Abfragetext und darf weder gespeichert
/// noch protokolliert werden.
/// </summary>
public sealed record WmiOperation(int ProcessId, DateTime ProcessCreatedUtc, DateTime TimeUtc, string Operation, bool IsLocal)
{
    // Ohne den Abfragetext, falls der Datensatz doch einmal ausgegeben wird.
    public override string ToString() => $"WMI-Operation von PID {ProcessId}";
}

/// <summary>
/// Liest die Nutzdaten des Ereignisses 11 von Microsoft-Windows-WMI-Activity. Laut Manifest (Version 0):
/// CorrelationId (UTF-16, nullterminiert), GroupOperationId und OperationId (je 32 Bit), Operation, ClientMachine,
/// ClientMachineFQDN, User (Zeichenketten), ClientProcessId (32 Bit), ClientProcessCreationTime (64 Bit),
/// NamespaceName (Zeichenkette), IsLocal (Boolean, 4 Byte). Von den Zeichenketten wird nur die Operation
/// gebildet, höchstens <see cref="MaxOperation"/> Zeichen. Bei zu kurzen oder kaputten Daten und anderer
/// Version wird <see langword="false"/> zurückgegeben.
/// </summary>
public static class WmiActivityEventReader
{
    public const int MaxOperation = 8192;

    public static bool TryRead(ReadOnlySpan<byte> data, int version, DateTime timestampUtc, [NotNullWhen(true)] out WmiOperation? result)
    {
        result = null;
        var offset = 0;
        if (version != 0
            || !TrySkipString(data, ref offset, out _)
            || data.Length - offset < 8)
        {
            return false;
        }

        offset += 8;
        if (!TrySkipString(data, ref offset, out var operation)
            || !TrySkipString(data, ref offset, out _)
            || !TrySkipString(data, ref offset, out _)
            || !TrySkipString(data, ref offset, out _)
            || data.Length - offset < 12)
        {
            return false;
        }

        var processId = ReadUInt32(data, offset);
        var created = ReadUInt64(data, offset + 4);
        offset += 12;
        if (!TrySkipString(data, ref offset, out _) || data.Length - offset < 4 || created > (ulong)DateTime.MaxValue.ToFileTimeUtc())
        {
            return false;
        }

        result = new WmiOperation(
            (int)processId,
            DateTime.FromFileTimeUtc((long)created),
            timestampUtc,
            new string(operation[..Math.Min(operation.Length, MaxOperation)]),
            ReadUInt32(data, offset) != 0);
        return true;
    }

    // Liefert die Zeichenkette als Ausschnitt der Daten und setzt den Versatz hinter ihre Null.
    private static bool TrySkipString(ReadOnlySpan<byte> data, ref int offset, out ReadOnlySpan<char> value)
    {
        var characters = MemoryMarshal.Cast<byte, char>(data[offset..]);
        var end = characters.IndexOf('\0');
        if (end < 0)
        {
            value = default;
            return false;
        }

        value = characters[..end];
        offset += (end + 1) * 2;
        return true;
    }
}
