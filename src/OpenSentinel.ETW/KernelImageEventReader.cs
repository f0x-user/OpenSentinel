using System.Diagnostics.CodeAnalysis;
using OpenSentinel.Core.Activity;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Nutzdaten des Ereignisses 5 (Modul geladen) von Microsoft-Windows-Kernel-Process. Laut Manifest
/// (Version 0): ImageBase und ImageSize (Zeiger), ProcessID, ImageCheckSum, TimeDateStamp (je 32 Bit),
/// DefaultBase (Zeiger), ImageName (UTF-16, nullterminiert); nur 64 Bit. Bei zu kurzen oder kaputten Daten und
/// anderer Version wird <see langword="false"/> zurückgegeben. Der Pfad ist ein Gerätepfad.
/// </summary>
public static class KernelImageEventReader
{
    private const int ProcessIdOffset = 16;
    private const int NameOffset = 36;

    public static bool TryRead(ReadOnlySpan<byte> data, int version, DateTime timestampUtc, [NotNullWhen(true)] out ModuleLoad? result)
    {
        result = null;
        if (version != 0 || data.Length < NameOffset || !TryReadString(data, NameOffset, out var name))
        {
            return false;
        }

        // Die PID aus den Nutzdaten: Der Ereigniskopf nennt den ladenden Thread, nicht sicher den Zielprozess.
        result = new ModuleLoad((int)ReadUInt32(data, ProcessIdOffset), timestampUtc, name);
        return true;
    }
}
