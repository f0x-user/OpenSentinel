using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenSentinel.Processes;

/// <summary>
/// Liest den ursprünglichen Dateinamen aus der Versionsressource, und zwar aus dem schon geöffneten Handle.
/// <c>FileVersionInfo</c> öffnet die Datei erneut über den Pfad: Der kann inzwischen eine andere Datei oder
/// eine Verknüpfung ins Netzwerk meinen. Die Datei ist fremd; jede Angabe wird vor dem Lesen begrenzt.
/// </summary>
internal static class VersionResource
{
    public const int MaxLength = 260;

    private const int VersionType = 16;
    private const int MaxEntries = 1024;
    private const int MaxBlock = 64 * 1024;
    private const uint Subdirectory = 0x8000_0000;

    /// <summary>OriginalFilename, sonst InternalName; <see langword="null"/>, wenn nichts Lesbares da ist.</summary>
    public static string? OriginalName(SafeFileHandle handle)
    {
        try
        {
            return ReadBlock(handle) is { } block ? Find(block, "OriginalFilename") ?? Find(block, "InternalName") : null;
        }
        // Eine kaputte oder absichtlich verbogene Datei darf die übrige Prüfung nicht scheitern lassen.
        catch (Exception exception) when (exception is BadImageFormatException or IOException or ArgumentException
            or OverflowException or InvalidOperationException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static byte[]? ReadBlock(SafeFileHandle handle)
    {
        PEHeaders headers;
        // Das Handle gehört dem Aufrufer und bleibt offen.
        using (var borrowed = new SafeFileHandle(handle.DangerousGetHandle(), ownsHandle: false))
        using (var stream = new FileStream(borrowed, FileAccess.Read))
        {
            stream.Position = 0;
            headers = new PEHeaders(stream);
        }

        if (headers.PEHeader?.ResourceTableDirectory is not { RelativeVirtualAddress: > 0 } resources
            || Offset(headers, resources.RelativeVirtualAddress) is not { } start)
        {
            return null;
        }

        // Drei Ebenen: Art, Name, Sprache. Von Name und Sprache zählt der erste Eintrag.
        var next = Entry(handle, start, VersionType);
        for (var level = 0; level < 2; level++)
        {
            if (next is not { } directory || (directory & Subdirectory) == 0)
            {
                return null;
            }

            next = Entry(handle, start + (directory & ~Subdirectory), null);
        }

        Span<byte> data = stackalloc byte[8];
        if (next is not { } leaf || (leaf & Subdirectory) != 0 || !TryRead(handle, start + leaf, data))
        {
            return null;
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
        if (size is 0 or > MaxBlock || Offset(headers, (int)BinaryPrimitives.ReadUInt32LittleEndian(data)) is not { } offset)
        {
            return null;
        }

        var block = new byte[size];
        return TryRead(handle, offset, block) ? block : null;
    }

    // Der Verweis des Eintrags mit dieser Nummer, ohne Nummer der des ersten Eintrags.
    private static uint? Entry(SafeFileHandle handle, long directory, int? id)
    {
        Span<byte> header = stackalloc byte[16];
        if (!TryRead(handle, directory, header))
        {
            return null;
        }

        var count = BinaryPrimitives.ReadUInt16LittleEndian(header[12..]) + BinaryPrimitives.ReadUInt16LittleEndian(header[14..]);
        Span<byte> entry = stackalloc byte[8];
        for (var i = 0; i < Math.Min(count, MaxEntries); i++)
        {
            if (!TryRead(handle, directory + 16 + (i * 8), entry))
            {
                return null;
            }

            if (id is null || BinaryPrimitives.ReadUInt32LittleEndian(entry) == id)
            {
                return BinaryPrimitives.ReadUInt32LittleEndian(entry[4..]);
            }
        }

        return null;
    }

    private static long? Offset(PEHeaders headers, int address)
    {
        foreach (var section in headers.SectionHeaders)
        {
            var relative = (long)address - section.VirtualAddress;
            if (relative >= 0 && relative < section.SizeOfRawData)
            {
                return section.PointerToRawData + relative;
            }
        }

        return null;
    }

    private static bool TryRead(SafeFileHandle handle, long offset, Span<byte> buffer)
    {
        var total = 0;
        int read;
        while (total < buffer.Length && (read = RandomAccess.Read(handle, buffer[total..], offset + total)) > 0)
        {
            total += read;
        }

        return total == buffer.Length;
    }

    // Ein Eintrag „String“ in VS_VERSIONINFO: Länge, Wertlänge in Zeichen, Typ 1, Schlüssel, Null, Auffüllung auf
    // 4 Byte, Wert. Gesucht wird der Schlüssel an einer Grenze, an der davor ein Eintragskopf steht.
    private static string? Find(ReadOnlySpan<byte> block, string key)
    {
        var text = MemoryMarshal.Cast<byte, char>(block);
        for (var start = 3; start + key.Length + 1 < text.Length; start++)
        {
            var header = start - 3;
            if ((header & 1) != 0 || text[start - 1] != 1 || !text[start..].StartsWith(key) || text[start + key.Length] != '\0')
            {
                continue;
            }

            var valueLength = text[header + 1];
            var value = (start + key.Length + 1 + 1) & ~1;
            if (valueLength == 0 || value >= text.Length)
            {
                continue;
            }

            var found = text.Slice(value, Math.Min(valueLength, text.Length - value));
            var end = found.IndexOf('\0');
            found = (end < 0 ? found : found[..end]).Trim();
            if (!found.IsEmpty)
            {
                return new string(found[..Math.Min(found.Length, MaxLength)]);
            }
        }

        return null;
    }
}
