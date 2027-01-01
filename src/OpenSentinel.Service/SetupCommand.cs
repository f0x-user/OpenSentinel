using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;
using OpenSentinel.Core.Configuration;
using OpenSentinel.ETW;
using OpenSentinel.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Was der Installer nicht selbst kann: das Konto der Oberfläche eintragen und Spuren beseitigen.</summary>
/// <param name="ServiceFolder">Ordner des Dienstes mit <c>opensentinel.json</c>; die Oberfläche liegt daneben in „UI“.</param>
/// <param name="FindUser">Das Konto, dem der Zugang gehören soll, oder <see langword="null"/>.</param>
/// <param name="UserHive">Öffnet die Registry eines Benutzers; <see langword="null"/>, wenn sie nicht geladen ist.</param>
internal sealed record SetupTarget(
    string ServiceFolder, TraceSessionNames Sessions, Func<SecurityIdentifier?> FindUser, Func<string, RegistryKey?> UserHive,
    Func<IEnumerable<string>> LoadedUsers)
{
    public static SetupTarget Installed { get; } = new(
        AppContext.BaseDirectory,
        new TraceSessionNames(),
        SessionUser.Find,
        sid => Registry.Users.OpenSubKey(sid, writable: true),
        Registry.Users.GetSubKeyNames);

    public string ConfigurationFile => Path.Combine(ServiceFolder, ServiceHost.ConfigurationFileName);

    public string InterfaceProgram =>
        Path.Combine(Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(ServiceFolder))!, "UI", "OpenSentinel.UI.exe");
}

/// <summary>
/// Der Befehl <c>setup</c>, den nur der Installer aufruft. <c>configure</c> trägt das angemeldete Konto ein,
/// <c>remove</c> räumt vor der Deinstallation auf. Der Dienst darf dabei nicht laufen.
/// </summary>
internal static class SetupCommand
{
    public const string Name = "setup";
    public const int Success = 0;
    public const int Failed = 1;
    public const int NoUser = 2;

    internal const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    // Merkt sich Windows, wenn der Autostart in den Windows-Einstellungen oder im Task-Manager umgeschaltet wird.
    internal const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    internal const string RunValue = "OpenSentinel";

    /// <returns><see cref="Success"/>, <see cref="Failed"/> oder <see cref="NoUser"/>.</returns>
    public static int Run(string[] args, TextWriter error, SetupTarget? target = null)
    {
        target ??= SetupTarget.Installed;
        switch (args)
        {
            case ["configure"]:
                return Configure(target, autostart: false, error);
            case ["configure", "--autostart"]:
                return Configure(target, autostart: true, error);
            case ["remove"]:
                return Remove(target, deleteData: false, error);
            case ["remove", "--delete-data"]:
                return Remove(target, deleteData: true, error);
            default:
                error.WriteLine("Diesen Befehl verwendet nur der Installer.");
                return Failed;
        }
    }

    private static int Configure(SetupTarget target, bool autostart, TextWriter error)
    {
        try
        {
            var content = File.ReadAllBytes(target.ConfigurationFile);
            var sid = InterfaceUserSetting.Read(content);
            // Ein schon eingetragenes Konto bleibt: Ein Update durch jemand anderen soll den Zugang nicht verschieben.
            if (sid.Length == 0)
            {
                if (target.FindUser() is not { } user || !IsAllowed(user.Value))
                {
                    error.WriteLine("Kein angemeldetes Benutzerkonto gefunden.");
                    return NoUser;
                }

                sid = user.Value;
                Replace(target.ConfigurationFile, InterfaceUserSetting.Write(content, sid));
            }

            if (autostart)
            {
                using var hive = target.UserHive(sid) ?? throw new IOException("Die Registry des Kontos ist nicht geladen.");
                using var key = hive.CreateSubKey(RunKey);
                key.SetValue(RunValue, $"\"{target.InterfaceProgram}\" --tray", RegistryValueKind.String);
            }

            return Success;
        }
        catch (Exception exception) when (IsExpected(exception))
        {
            error.WriteLine(exception.Message);
            return Failed;
        }
    }

    private static bool IsAllowed(string sid) =>
        new InterfaceOptionsValidator().Validate(null, new InterfaceOptions { AllowedUserSid = sid }).Succeeded;

    // Erst vollständig daneben schreiben: Eine halbe Konfiguration verhinderte den Start des Dienstes.
    private static void Replace(string path, byte[] content)
    {
        var temporary = path + ".new";
        File.WriteAllBytes(temporary, content);
        File.Move(temporary, path, overwrite: true);
    }

    private static int Remove(SetupTarget target, bool deleteData, TextWriter error)
    {
        var result = Success;
        Try(() => StopPrograms(target));
        foreach (var session in new[]
        {
            target.Sessions.CoreSession, target.Sessions.SystemSession, target.Sessions.FileSession,
            target.Sessions.RegistrySession, target.Sessions.InventorySession, target.Sessions.NetworkSession,
            target.Sessions.ModuleSession, target.Sessions.WmiSession,
        })
        {
            Try(() => TraceSessionBase.StopLeftover(session));
        }

        foreach (var user in target.LoadedUsers())
        {
            Try(() => RemoveAutostart(target, user));
        }

        if (deleteData)
        {
            Try(() => DeleteData(target, error));
        }

        return result;

        // Was sich nicht entfernen lässt, soll den Rest nicht aufhalten.
        void Try(Action step)
        {
            try
            {
                step();
            }
            catch (Exception exception) when (IsExpected(exception))
            {
                error.WriteLine(exception.Message);
                result = Failed;
            }
        }
    }

    /// <summary>Beendet die Oberfläche und einen hängenden Dienst, aber nur die Programme genau dieser Installation.</summary>
    private static void StopPrograms(SetupTarget target)
    {
        var service = Path.Combine(target.ServiceFolder, "OpenSentinel.Service.exe");
        foreach (var program in new[] { target.InterfaceProgram, service })
        {
            foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(program)))
            {
                using (process)
                {
                    if (process.Id == Environment.ProcessId
                        || !string.Equals(ImagePath(process), program, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    process.Kill();
                    process.WaitForExit(TimeSpan.FromSeconds(10));
                }
            }
        }
    }

    private static string? ImagePath(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        // Inzwischen beendet oder geschützt, also keines der eigenen.
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }

    private static void RemoveAutostart(SetupTarget target, string user)
    {
        using var hive = target.UserHive(user);
        using var run = hive?.OpenSubKey(RunKey, writable: true);
        if (run?.GetValue(RunValue) is not string command
            || !command.Contains(target.InterfaceProgram, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        run.DeleteValue(RunValue, throwOnMissingValue: false);
        using var approved = hive!.OpenSubKey(ApprovedKey, writable: true);
        approved?.DeleteValue(RunValue, throwOnMissingValue: false);
    }

    private static void DeleteData(SetupTarget target, TextWriter error)
    {
        var sid = InterfaceUserSetting.Read(File.ReadAllBytes(target.ConfigurationFile));
        if (!CommandOptions.TryReadDataDirectory([], error, out var directory, target.ServiceFolder))
        {
            throw new IOException("Der Datenordner ist unbekannt, es wurden keine Daten gelöscht.");
        }

        if (!DataDirectory.Delete(directory))
        {
            throw new IOException($"Der Ordner „{directory}“ enthält fremde Dateien und bleibt bestehen.");
        }

        if (sid.Length > 0 && SessionUser.LocalSettingsFolder(sid) is { } folder)
        {
            // Der Ordner gehört dem Benutzer, dieser Befehl hat Adminrechte: keinen Verknüpfungen folgen.
            LocalFile.Delete(Path.Combine(folder, "ui.json"));
            LocalFile.DeleteEmptyDirectory(folder);
        }

        // Zuletzt: Scheitert vorher etwas, nennt sie einem neuen Versuch noch den Datenordner.
        File.Delete(target.ConfigurationFile);
    }

    private static bool IsExpected(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or InvalidOperationException or InvalidDataException
            or StorageException or System.Security.SecurityException or System.ComponentModel.Win32Exception
            or System.Text.Json.JsonException or System.Runtime.InteropServices.COMException;
}
