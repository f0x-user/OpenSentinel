using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Nutzdaten von Microsoft-Windows-Kernel-Process. Nötig, weil TraceEvent bei Start und Bestand
/// alle Felder hinter dem SID „MandatoryLabel“ nicht liefert. Bei zu kurzen oder kaputten Daten wird
/// <see langword="false"/> zurückgegeben. Unbekannte höhere Versionen werden wie die höchste bekannte gelesen.
/// </summary>
public static class KernelProcessEventReader
{
    private static readonly long MaxFileTime = DateTime.MaxValue.ToFileTimeUtc();

    public static bool TryReadStart(ReadOnlySpan<byte> data, int version, DateTime timestampUtc, [NotNullWhen(true)] out ProcessStarted? result) =>
        version >= 3
            ? TryReadExtended(data, timestampUtc, false, out result)
            : TryReadBasic(data, hasFlags: version >= 1, timestampUtc, false, out result);

    public static bool TryReadRundown(ReadOnlySpan<byte> data, int version, DateTime timestampUtc, [NotNullWhen(true)] out ProcessStarted? result) =>
        version >= 1
            ? TryReadExtended(data, timestampUtc, true, out result)
            : TryReadBasic(data, hasFlags: true, timestampUtc, true, out result);

    public static bool TryReadStop(ReadOnlySpan<byte> data, int version, DateTime timestampUtc, [NotNullWhen(true)] out ProcessStopped? result)
    {
        result = null;
        var hasSequence = version >= 2;
        var created = hasSequence ? 12 : 4;
        var exitCode = created + 16;
        if (version < 0 || data.Length < exitCode + 4
            || !TryReadTime(data[created..], out var createdUtc)
            || !TryReadTime(data[(created + 8)..], out var exitedUtc))
        {
            return false;
        }

        result = new ProcessStopped(
            timestampUtc,
            ReadInt32(data),
            hasSequence ? BinaryPrimitives.ReadUInt64LittleEndian(data[4..]) : null,
            createdUtc,
            exitedUtc,
            ReadInt32(data[exitCode..]));
        return true;
    }

    // Start v0 bis v2 und Bestand v0.
    private static bool TryReadBasic(ReadOnlySpan<byte> data, bool hasFlags, DateTime timestampUtc, bool isRundown, [NotNullWhen(true)] out ProcessStarted? result)
    {
        result = null;
        var name = hasFlags ? 24 : 20;
        if (data.Length < name
            || !TryReadTime(data[4..], out var createdUtc)
            || !TryReadString(data[name..], out var imagePath))
        {
            return false;
        }

        result = new ProcessStarted(
            timestampUtc, ReadInt32(data), null, createdUtc, ReadInt32(data[12..]), null, ReadInt32(data[16..]), null, imagePath, isRundown);
        return true;
    }

    // Start ab v3 und Bestand ab v1.
    private static bool TryReadExtended(ReadOnlySpan<byte> data, DateTime timestampUtc, bool isRundown, [NotNullWhen(true)] out ProcessStarted? result)
    {
        const int Sid = 48;
        const int MaxSubAuthorities = 15;

        result = null;
        if (data.Length < Sid + 8 || data[Sid + 1] > MaxSubAuthorities)
        {
            return false;
        }

        var name = Sid + 8 + (4 * data[Sid + 1]);
        if (data.Length < name
            || !TryReadTime(data[12..], out var createdUtc)
            || !TryReadString(data[name..], out var imagePath))
        {
            return false;
        }

        result = new ProcessStarted(
            timestampUtc,
            ReadInt32(data),
            BinaryPrimitives.ReadUInt64LittleEndian(data[4..]),
            createdUtc,
            ReadInt32(data[20..]),
            BinaryPrimitives.ReadUInt64LittleEndian(data[24..]),
            ReadInt32(data[32..]),
            ReadInt32(data[44..]) != 0,
            imagePath,
            isRundown);
        return true;
    }

    private static int ReadInt32(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadInt32LittleEndian(data);

    private static bool TryReadTime(ReadOnlySpan<byte> data, out DateTime value)
    {
        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(data);
        var valid = fileTime >= 0 && fileTime <= MaxFileTime;
        value = valid ? DateTime.FromFileTimeUtc(fileTime) : default;
        return valid;
    }

    private static bool TryReadString(ReadOnlySpan<byte> data, out string value)
    {
        var characters = MemoryMarshal.Cast<byte, char>(data);
        var end = characters.IndexOf('\0');
        value = end < 0 ? "" : new string(characters[..end]);
        return end >= 0;
    }
}
