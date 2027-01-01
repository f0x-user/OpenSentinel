using System.Security.AccessControl;
using System.Security.Principal;

namespace OpenSentinel.Storage;

/// <summary>Legt den Datenordner an, auf den nur SYSTEM und Administratoren zugreifen dürfen.</summary>
public static class DataDirectory
{
    private static SecurityIdentifier System => new(WellKnownSidType.LocalSystemSid, null);

    private static SecurityIdentifier Administrators => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>Vollständiger Pfad des Datenordners, ohne etwas anzulegen. Leer bedeutet %ProgramData%\OpenSentinel.</summary>
    public static string Resolve(string? path) => string.IsNullOrWhiteSpace(path)
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OpenSentinel")
        : Path.GetFullPath(path);

    /// <summary>
    /// Leerer Pfad bedeutet %ProgramData%\OpenSentinel. Ein ausdrücklich genannter Ordner wird in einem nicht
    /// erhöhten Prozess ohne besondere Rechte angelegt (Entwicklung und Tests).
    /// </summary>
    public static string Prepare(string? path)
    {
        var isDefault = string.IsNullOrWhiteSpace(path);
        var full = Resolve(path);
        try
        {
            if (isDefault || Environment.IsPrivilegedProcess)
            {
                PrepareSecured(full);
            }
            else
            {
                Directory.CreateDirectory(full);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            throw new StorageException($"Datenordner „{full}“ kann nicht vorbereitet werden: {exception.Message}", exception);
        }

        return full;
    }

    /// <summary>
    /// Löscht alles, was OpenSentinel in diesem Ordner angelegt hat, und den Ordner selbst, wenn er danach leer ist.
    /// Der Dienst darf nicht laufen.
    /// </summary>
    /// <returns><see langword="false"/>, wenn fremde Dateien übrig sind und der Ordner deshalb stehen bleibt.</returns>
    /// <exception cref="StorageException">Der Ordner ist nicht vertrauenswürdig; dann wird nichts gelöscht.</exception>
    public static bool Delete(string path)
    {
        if (!Directory.Exists(path))
        {
            return true;
        }

        EnsureTrustedOwner(path);
        EnsureOnlyTrustedAccess(path);
        return DeleteOwnFiles(path);
    }

    internal static bool DeleteOwnFiles(string path)
    {
        foreach (var file in StorageFiles.All(path))
        {
            File.Delete(file);
        }

        if (Directory.EnumerateFileSystemEntries(path).Any())
        {
            return false;
        }

        Directory.Delete(path);
        return true;
    }

    private static void PrepareSecured(string path)
    {
        if (!Directory.Exists(path))
        {
            if (Path.GetDirectoryName(path) is { } parent)
            {
                Directory.CreateDirectory(parent);
            }

            var security = CreateAccessRules();
            security.SetOwner(Administrators);
            security.CreateDirectory(path);
        }

        // Auch nach dem Anlegen prüfen: Jemand anderes kann den Ordner gerade erst erstellt haben.
        EnsureTrustedOwner(path);
        EnsureOnlyTrustedAccess(path);
    }

    /// <summary>
    /// Ein Ordner, in den andere Konten schreiben konnten, wird nicht nachträglich abgesichert, sondern abgelehnt:
    /// Er könnte bereits untergeschobene Dateien enthalten, und offene Zugriffe blieben bestehen.
    /// </summary>
    internal static void EnsureOnlyTrustedAccess(string path)
    {
        var rules = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Allow && !IsTrusted((SecurityIdentifier)rule.IdentityReference))
            {
                throw new StorageException($"Datenordner „{path}“ erlaubt weiteren Konten den Zugriff und wird nicht verwendet. Bitte prüfen und löschen oder einen neuen Ordner angeben.");
            }
        }
    }

    /// <summary>In ProgramData kann jeder Benutzer vorab Ordner anlegen; solche werden nicht verwendet.</summary>
    internal static void EnsureTrustedOwner(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new StorageException($"Datenordner „{path}“ ist eine Verknüpfung und wird nicht verwendet.");
        }

        var owner = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        if (owner is not SecurityIdentifier sid || !IsTrusted(sid))
        {
            throw new StorageException(
                $"Datenordner „{path}“ gehört weder SYSTEM noch den Administratoren und wird nicht verwendet. Bitte prüfen und löschen.");
        }
    }

    private static bool IsTrusted(SecurityIdentifier sid) => sid == System || sid == Administrators;

    private static DirectorySecurity CreateAccessRules()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { System, Administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(
                sid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        return security;
    }
}
