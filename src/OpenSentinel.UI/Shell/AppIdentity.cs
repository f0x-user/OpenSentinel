using System.Runtime.InteropServices;

namespace OpenSentinel.UI.Shell;

/// <summary>Unter welcher Kennung Windows die Oberfläche führt.</summary>
public static partial class AppIdentity
{
    /// <summary>Dieselbe Kennung trägt die Verknüpfung im Startmenü, die der Installer anlegt.</summary>
    public const string AppUserModelId = "OpenSentinel.UI";

    /// <summary>Setzt die Kennung für diesen Prozess. Ein Fehlschlag betrifft nur den Absender der Hinweise.</summary>
    public static bool Apply() => SetCurrentProcessExplicitAppUserModelID(AppUserModelId) >= 0;

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetCurrentProcessExplicitAppUserModelID(string appId);
}
