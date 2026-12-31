using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Processes;

/// <summary>Fragt nur lesend ab, ob ein Prozess noch läuft und aus welcher Datei er stammt.</summary>
public static partial class RunningImage
{
    private const uint QueryLimitedInformation = 0x1000;
    private const uint StillActive = 259;

    /// <summary>
    /// Wahr, wenn der Prozess mit dieser PID und Erstellungszeit noch läuft und Windows für ihn
    /// <paramref name="path"/> nennt. Kann er nicht abgefragt werden, ist das Ergebnis falsch.
    /// </summary>
    public static bool Matches(ProcessKey key, string path)
    {
        using var process = OpenProcess(QueryLimitedInformation, false, key.ProcessId);
        if (process.IsInvalid
            || !GetProcessTimes(process, out var created, out _, out _, out _)
            || created != key.CreatedUtc.ToFileTimeUtc()
            || !GetExitCodeProcess(process, out var exitCode)
            || exitCode != StillActive)
        {
            return false;
        }

        var buffer = new char[32_768];
        var length = (uint)buffer.Length;
        return QueryFullProcessImageName(process, 0, buffer, ref length)
            && buffer.AsSpan(0, (int)length).Equals(path, StringComparison.OrdinalIgnoreCase);
    }

    [LibraryImport("kernel32.dll")]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(SafeProcessHandle process, out uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, [Out] char[] name, ref uint size);
}
