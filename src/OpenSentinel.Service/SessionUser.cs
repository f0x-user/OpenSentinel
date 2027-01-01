using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace OpenSentinel.Service;

/// <summary>
/// Das Konto, das an der Windows-Sitzung dieses Prozesses angemeldet ist. Nicht das Konto des Prozesses selbst:
/// Die Abfrage nach Adminrechten kann ein anderes bestätigt haben.
/// </summary>
internal static partial class SessionUser
{
    private const uint CurrentSession = uint.MaxValue;
    private const int UserName = 5;
    private const int DomainName = 7;
    private const string ProfileList = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    /// <returns><see langword="null"/>, wenn niemand angemeldet ist oder Windows das Konto nicht auflösen kann.</returns>
    public static SecurityIdentifier? Find()
    {
        if (Query(UserName) is not { Length: > 0 } user || Query(DomainName) is not { } domain)
        {
            return null;
        }

        try
        {
            return (SecurityIdentifier)new NTAccount(domain, user).Translate(typeof(SecurityIdentifier));
        }
        catch (Exception exception) when (exception is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    /// <summary>Ordner, in dem die Oberfläche dieses Kontos ihre Einstellungen ablegt.</summary>
    public static string? LocalSettingsFolder(string sid)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"{ProfileList}\{sid}");
        return key?.GetValue("ProfileImagePath") is string profile && profile.Length > 3 && profile[1..3] == @":\"
            ? Path.Combine(profile, "AppData", "Local", "OpenSentinel")
            : null;
    }

    private static string? Query(int information)
    {
        if (!WTSQuerySessionInformationW(0, CurrentSession, information, out var buffer, out _))
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformationW(nint server, uint session, int information, out nint buffer, out uint bytes);

    [LibraryImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WTSFreeMemory(nint buffer);
}
