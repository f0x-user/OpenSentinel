using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Processes;

namespace OpenSentinel.Service;

/// <summary>
/// Die neue Zieldatei eines Exports. Der Befehl hat Adminrechte und schreibt in einen Ordner, den andere Programme
/// verändern können: Die Datei wird nur neu angelegt, ohne Verknüpfungen zu folgen und ohne Freigabe für andere. Sie
/// ist bis <see cref="Keep"/> zum Löschen vorgemerkt; Windows entfernt sie so auch, wenn der Prozess hart endet.
/// </summary>
internal sealed unsafe partial class ExportFile : IDisposable
{
    // FILE_INFO_BY_HANDLE_CLASS.FileDispositionInfo; die Struktur FILE_DISPOSITION_INFO ist ein BOOLEAN (1 Byte).
    // SetFileInformationByHandle verlangt dafür einen mit DELETE geöffneten Handle.
    private const int FileDispositionInfo = 4;

    private static readonly string[] ReservedNames =
    [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        .. "0123456789¹²³".SelectMany(digit => new[] { $"COM{digit}", $"LPT{digit}" }),
    ];

    private readonly SafeFileHandle _handle;

    private ExportFile(SafeFileHandle handle)
    {
        _handle = handle;
        Stream = new FileStream(handle, FileAccess.Write);
    }

    public FileStream Stream { get; }

    /// <summary>
    /// Nur <c>X:\…\name.zip</c> auf einem lokalen Laufwerk, ohne mehrdeutige Teile und nicht im Datenordner.
    /// </summary>
    /// <returns>Warum das Ziel unzulässig ist, sonst <see langword="null"/>.</returns>
    public static string? Check(string path, string dataDirectory)
    {
        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
        {
            return "Das Ziel muss ein vollständiger Pfad der Form „X:\\Ordner\\name.zip“ sein.";
        }

        foreach (var name in path[3..].Split('\\'))
        {
            // Leere Teile, „.“, „..“, Datenströme, Punkt oder Leerzeichen am Ende, Gerätenamen und Kurznamen (8.3).
            if (name.Length == 0 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name[^1] is '.' or ' '
                || ReservedNames.Contains(name.Split('.')[0].TrimEnd(' '), StringComparer.OrdinalIgnoreCase)
                || IsShortName(name))
            {
                return "Der Zielpfad enthält einen unzulässigen Namen.";
            }
        }

        if (!path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) || Path.GetFileName(path).Length <= 4)
        {
            return "Das Ziel muss eine Datei mit der Endung .zip sein.";
        }

        if (new DriveInfo(path[..3]).DriveType is not (DriveType.Fixed or DriveType.Removable))
        {
            return "Das Ziel muss auf einem lokalen Laufwerk liegen.";
        }

        return IsInside(path, Path.GetFullPath(dataDirectory)) ? InsideDataDirectory : null;
    }

    /// <summary>Legt die Datei an. <see cref="Check"/> muss vorher bestanden sein.</summary>
    /// <exception cref="TargetExistsException">Das Ziel gibt es schon.</exception>
    /// <exception cref="ReparsePointException">Der Pfad enthält eine Verknüpfung.</exception>
    /// <exception cref="FileNotFoundException">Der Ordner fehlt.</exception>
    public static ExportFile Create(string path)
    {
        var handle = LocalFile.CreateNew(path);
        try
        {
            SetDelete(handle, delete: true);
            return new ExportFile(handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Vergleicht die tatsächlichen Pfade: Kurznamen oder ein umgeleiteter Laufwerksbuchstabe täuschen den Vergleich
    /// der Zeichen in <see cref="Check"/>.
    /// </summary>
    /// <returns>Warum das Ziel unzulässig ist, sonst <see langword="null"/>.</returns>
    public string? CheckLocation(string dataDirectory)
    {
        var target = FinalPath(_handle);
        // Nur ein Laufwerkspfad „\\?\X:\…“, kein „\\?\UNC\…“.
        if (target.Length < 7 || target[5] != ':')
        {
            return "Das Ziel muss auf einem lokalen Laufwerk liegen.";
        }

        var full = Path.GetFullPath(dataDirectory);
        if (full is [_, ':', ..])
        {
            using var directory = LocalFile.OpenDirectory(full);
            full = FinalPath(directory);
        }

        return IsInside(target, full) ? InsideDataDirectory : null;
    }

    /// <summary>Behält die Datei. Vorher muss alles auf dem Datenträger stehen.</summary>
    public void Keep()
    {
        Stream.Flush(flushToDisk: true);
        SetDelete(_handle, delete: false);
    }

    public void Dispose()
    {
        Stream.Dispose();
        _handle.Dispose();
    }

    private const string InsideDataDirectory = "Das Ziel darf nicht im Datenordner von OpenSentinel liegen.";

    private static bool IsInside(string path, string directory) =>
        path.StartsWith(directory.TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase);

    private static bool IsShortName(string name)
    {
        var tilde = name.IndexOf('~', StringComparison.Ordinal);
        return tilde >= 0 && tilde + 1 < name.Length && char.IsAsciiDigit(name[tilde + 1]);
    }

    private static void SetDelete(SafeFileHandle handle, bool delete)
    {
        var disposition = (byte)(delete ? 1 : 0);
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof(byte)))
        {
            throw new IOException(Marshal.GetLastPInvokeErrorMessage());
        }
    }

    private static string FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[32_768];
        uint length;
        fixed (char* pointer = buffer)
        {
            // Flags 0: normalisiert, mit langen Namen und Laufwerksbuchstaben.
            length = GetFinalPathNameByHandle(handle, pointer, (uint)buffer.Length, 0);
        }

        return length > 0 && length < buffer.Length
            ? new string(buffer, 0, (int)length)
            : throw new IOException(Marshal.GetLastPInvokeErrorMessage());
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, void* information, uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetFinalPathNameByHandle(SafeFileHandle file, char* path, uint length, uint flags);
}
