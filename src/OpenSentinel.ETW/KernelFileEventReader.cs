using System.Diagnostics.CodeAnalysis;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Nutzdaten von Microsoft-Windows-Kernel-File (64 Bit, gepackt, little endian). Bei zu kurzen
/// Daten oder unbekannter Ereignisnummer wird <see langword="false"/> zurückgegeben. Die Ereignisse 12 bis
/// 28 haben in Version 0 ein anderes Layout; höhere Versionen werden wie Version 1 gelesen.
/// </summary>
public static class KernelFileEventReader
{
    public static bool TryRead(
        int eventId, int version, ReadOnlySpan<byte> data, DateTime timestampUtc, int processId, [NotNullWhen(true)] out FileEvent? result)
    {
        result = null;
        if (version < 0)
        {
            return false;
        }

        var old = version == 0;
        switch (eventId)
        {
            case 10 or 11:
                if (TryReadName(data, out var key, out var name))
                {
                    result = new FileNamed(timestampUtc, processId, key, name, eventId == 11);
                }

                break;
            case 12:
                if (TryReadString(data, old ? 36 : 32, out var created))
                {
                    result = new FileCreateRequested(
                        timestampUtc, processId, ReadUInt64(data, 0), ReadUInt64(data, old ? 16 : 8), ReadUInt32(data, old ? 24 : 20), created);
                }

                break;
            case 13 or 14:
                if (data.Length >= (old ? 32 : 28))
                {
                    var closedObject = ReadUInt64(data, old ? 16 : 8);
                    var closedKey = ReadUInt64(data, old ? 24 : 16);
                    result = eventId == 13
                        ? new FileCleanedUp(timestampUtc, processId, closedObject, closedKey)
                        : new FileClosed(timestampUtc, processId, closedObject, closedKey);
                }

                break;
            case 15 or 16:
                if (data.Length >= (old ? 48 : 44))
                {
                    result = new FileTransferRequested(
                        timestampUtc,
                        processId,
                        eventId == 16,
                        ReadUInt64(data, 8),
                        ReadUInt64(data, old ? 24 : 16),
                        ReadUInt64(data, old ? 32 : 24),
                        ReadUInt32(data, old ? 44 : 40));
                }

                break;
            case 17:
                if (data.Length >= (old ? 44 : 40))
                {
                    result = new FileInformationRequested(
                        timestampUtc,
                        processId,
                        ReadUInt64(data, 0),
                        ReadUInt64(data, old ? 16 : 8),
                        ReadUInt64(data, old ? 24 : 16),
                        ReadUInt32(data, old ? 40 : 36));
                }

                break;
            case 24:
                if (data.Length >= 20)
                {
                    result = new FileOperationEnded(timestampUtc, processId, ReadUInt64(data, 0), ReadUInt64(data, 8), ReadUInt32(data, 16));
                }

                break;
            case 26 or 27 or 28:
                if (TryReadString(data, old ? 44 : 40, out var path))
                {
                    var operation = eventId switch
                    {
                        26 => FilePathOperation.Delete,
                        27 => FilePathOperation.Rename,
                        _ => FilePathOperation.Link,
                    };
                    result = new FilePathRequested(
                        timestampUtc,
                        processId,
                        operation,
                        ReadUInt64(data, 0),
                        ReadUInt64(data, old ? 16 : 8),
                        ReadUInt64(data, old ? 24 : 16),
                        path);
                }

                break;
        }

        return result is not null;
    }

    /// <summary>FileKey und Name; so aufgebaut sind die Ereignisse 10 und 11 und der Bestand „FileRundown“.</summary>
    public static bool TryReadName(ReadOnlySpan<byte> data, out ulong fileKey, out string name)
    {
        fileKey = 0;
        if (!TryReadString(data, 8, out name))
        {
            return false;
        }

        fileKey = ReadUInt64(data, 0);
        return true;
    }
}
