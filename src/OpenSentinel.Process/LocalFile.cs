using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenSentinel.Processes;

/// <summary>Der Pfad enthält eine Verknüpfung und wurde deshalb nicht geöffnet.</summary>
public sealed class ReparsePointException(string message) : IOException(message);

/// <summary>
/// Öffnet Dateien nur lesend und ohne Verknüpfungen zu folgen. Windows prüft das beim Öffnen selbst;
/// eine vorherige Prüfung des Pfads ließe sich durch schnelles Austauschen eines Ordners umgehen und
/// der privilegierte Dienst so zu einer Netzwerkanmeldung verleiten.
/// </summary>
internal static unsafe partial class LocalFile
{
    private const uint TraverseAccess = 0x20 | 0x00100000; // FILE_TRAVERSE | SYNCHRONIZE
    private const uint ReadAccess = 0x80000000 | 0x00100000; // GENERIC_READ | SYNCHRONIZE
    // Kein Schreiben während der Prüfung: Hash und Signatur gehören so zum selben Inhalt.
    // Ein laufendes Programm lässt sich ohnehin nicht überschreiben, Umbenennen und Löschen bleiben möglich.
    private const uint ShareReadDelete = 5;
    private const uint ShareAll = 7;
    private const uint OpenExisting = 1;
    private const uint DirectoryOnly = 0x1;
    private const uint Synchronous = 0x20;
    private const uint NoDirectory = 0x40;
    private const uint CompleteIfOplocked = 0x100;
    private const uint NoRecall = 0x00400000;
    private const uint CaseInsensitive = 0x40;
    private const uint DontReparse = 0x1000;

    private const uint OplockBreakInProgress = 0x00000108;
    private const uint ReparsePointEncountered = 0xC000050B;
    private const uint NameNotFound = 0xC0000034;
    private const uint PathNotFound = 0xC000003A;

    /// <param name="path">Vollständiger Pfad der Form „X:\…“.</param>
    public static SafeFileHandle Open(string path)
    {
        // Der Laufwerksbuchstabe ist selbst ein Verweis; das Verbot gilt deshalb erst unterhalb der Wurzel.
        using var root = Create(@"\??\" + path[..3], 0, TraverseAccess, ShareAll, DirectoryOnly | Synchronous, CaseInsensitive);
        // Ein anderes Programm kann das Öffnen über einen Oplock beliebig lange aufhalten. Statt zu warten,
        // wird kurz erneut versucht und dann ein Fehler gemeldet.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return Create(
                    path[3..], root.DangerousGetHandle(), ReadAccess, ShareReadDelete,
                    NoDirectory | Synchronous | NoRecall | CompleteIfOplocked, CaseInsensitive | DontReparse);
            }
            catch (OplockException) when (attempt < 5)
            {
                Thread.Sleep(100);
            }
        }
    }

    private static SafeFileHandle Create(string name, nint root, uint access, uint share, uint options, uint attributes)
    {
        if (name.Length > 32_000)
        {
            throw new PathTooLongException("Pfad ist zu lang.");
        }

        fixed (char* pointer = name)
        {
            var length = (ushort)(name.Length * sizeof(char));
            var text = new UnicodeString { Length = length, MaximumLength = length, Buffer = pointer };
            var target = new ObjectAttributes { Length = (uint)sizeof(ObjectAttributes), Root = root, Name = &text, Attributes = attributes };
            IoStatusBlock io;
            var status = NtCreateFile(out var handle, access, &target, &io, 0, 0, share, OpenExisting, options, 0, 0);
            if (status == OplockBreakInProgress)
            {
                // Geöffnet, aber Lesen würde bis zur Freigabe durch das andere Programm warten.
                new SafeFileHandle(handle, ownsHandle: true).Dispose();
                throw new OplockException();
            }

            return status switch
            {
                0 => new SafeFileHandle(handle, ownsHandle: true),
                ReparsePointEncountered => throw new ReparsePointException("Pfad enthält eine Verknüpfung."),
                NameNotFound or PathNotFound => throw new FileNotFoundException(),
                _ => throw new IOException(Marshal.GetPInvokeErrorMessage((int)RtlNtStatusToDosError(status))),
            };
        }
    }

    internal sealed class OplockException() : IOException("Datei wird von einem anderen Programm zurückgehalten.");

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public char* Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public uint Length;
        public nint Root;
        public UnicodeString* Name;
        public uint Attributes;
        public nint SecurityDescriptor;
        public nint SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        public nint Status;
        public nint Information;
    }

    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint NtCreateFile(
        out nint handle, uint access, ObjectAttributes* attributes, IoStatusBlock* status, nint allocationSize,
        uint fileAttributes, uint share, uint disposition, uint options, nint extendedAttributes, uint extendedLength);

    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint RtlNtStatusToDosError(uint status);
}
