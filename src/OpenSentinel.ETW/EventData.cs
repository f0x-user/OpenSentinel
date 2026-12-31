using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace OpenSentinel.ETW;

/// <summary>Lesen der Nutzdaten von Ereignissen; die Länge prüft der Aufrufer.</summary>
internal static class EventData
{
    public static uint ReadUInt32(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);

    public static ulong ReadUInt64(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(data[offset..]);

    /// <summary>Nullterminierte UTF-16-Zeichenkette ab <paramref name="offset"/>.</summary>
    public static bool TryReadString(ReadOnlySpan<byte> data, int offset, out string value)
    {
        value = "";
        if (offset > data.Length)
        {
            return false;
        }

        var characters = MemoryMarshal.Cast<byte, char>(data[offset..]);
        var end = characters.IndexOf('\0');
        if (end < 0)
        {
            return false;
        }

        value = new string(characters[..end]);
        return true;
    }
}
