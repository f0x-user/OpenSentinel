using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>Wie weit einem Programm vertraut wird.</summary>
public enum ProgramRole
{
    /// <summary>Prüfung offen oder ohne sicheres Ergebnis.</summary>
    Unknown,

    /// <summary>Gehört zu Windows oder liegt in einem Programmordner.</summary>
    Protected,

    /// <summary>Gültig signiert und bestätigt oder vom Benutzer freigegeben.</summary>
    Trusted,

    /// <summary>Vertrauenswürdiger Interpreter oder Werkzeug, das fremde Befehle ausführt.</summary>
    Tool,

    /// <summary>Nicht signiert, ungültig signiert oder nicht prüfbar.</summary>
    Unfamiliar,
}

/// <summary>Ordnet Programme nach Ort, Name und Signatur ein.</summary>
public static class ProgramClassifier
{
    private const StringComparison Ignore = StringComparison.OrdinalIgnoreCase;

    private static readonly HashSet<string> Tools = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
        "curl", "tar", "bsdtar", "reg", "schtasks", "wmic", "msbuild", "installutil", "bash", "sh", "python", "pythonw",
        "node", "wsl",
    };

    // Unter Windows, aber für normale Benutzer beschreibbar.
    private static readonly string[] WritableFolders =
    [
        @"\Temp\", @"\Tasks\", @"\Tracing\", @"\System32\spool\drivers\color\", @"\System32\Tasks\", @"\debug\WIA\",
        @"\Registration\CRMLog\", @"\System32\Microsoft\Crypto\RSA\MachineKeys\", @"\SysWOW64\Tasks\",
        @"\System32\FxsTmp\", @"\SysWOW64\FxsTmp\", @"\System32\Com\dmp\", @"\SysWOW64\Com\dmp\",
        @"\System32\spool\PRINTERS\", @"\System32\spool\SERVERS\", @"\SysWOW64\spool\drivers\color\",
    ];

    public static ProgramRole Classify(ProcessInfo? info, AnalysisSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (info is null)
        {
            return ProgramRole.Unknown;
        }

        var inspection = info.Inspection;
        var path = info.ImagePath;
        var confirmed = inspection is { SignatureStatus: SignatureStatus.Valid, ImageConfirmed: true };
        var underWindows = path is not null && IsPlainPath(path) && IsUnder(path, settings.WindowsDirectory);

        // Unter Windows reicht der Ort allein nicht, weil manche Unterordner jeder beschreiben darf und die Liste
        // unvollständig sein kann: Nicht signierte Programme sind dort nie geschützt. Ohne Ergebnis (offen, Error,
        // NotChecked) zählt der Ort, denn Systemprozesse und kurzlebige Prozesse lassen sich oft nicht prüfen.
        var isProtected = path is not null && IsProtectedLocation(path, settings)
            && !(underWindows && inspection?.SignatureStatus is SignatureStatus.NotSigned or SignatureStatus.Invalid);

        // Auch eine umbenannte Kopie bleibt ein Werkzeug; sonst gälte sie als vertraut und trennte die Kette.
        if (path is not null && (isProtected || confirmed) && (IsTool(path) || OriginalTool(info) is not null))
        {
            return ProgramRole.Tool;
        }

        var invalid = inspection?.SignatureStatus == SignatureStatus.Invalid;
        if (underWindows && invalid)
        {
            return ProgramRole.Unknown;
        }

        if (isProtected)
        {
            return invalid ? ProgramRole.Unknown : ProgramRole.Protected;
        }

        if (inspection is { ImageConfirmed: true, Sha256: { } hash } && IsAllowed(hash, settings))
        {
            return ProgramRole.Trusted;
        }

        if (inspection is null || path is null)
        {
            return ProgramRole.Unknown;
        }

        if (inspection.SignatureStatus == SignatureStatus.Valid)
        {
            return confirmed ? ProgramRole.Trusted : ProgramRole.Unknown;
        }

        return ProgramRole.Unfamiliar;
    }

    /// <summary>
    /// Ob ein Pfad unter Windows oder den Programmordnern liegt, ohne die beschreibbaren Unterordner. Geräte-
    /// und 8.3-Pfade lassen sich nicht sicher vergleichen und gelten nie als geschützt.
    /// </summary>
    public static bool IsProtectedLocation(string path, AnalysisSettings settings)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(settings);
        if (!IsPlainPath(path))
        {
            return false;
        }

        if (IsUnder(path, settings.WindowsDirectory))
        {
            var relative = path.AsSpan(settings.WindowsDirectory.TrimEnd('\\').Length);
            foreach (var folder in WritableFolders)
            {
                if (relative.StartsWith(folder, Ignore))
                {
                    return false;
                }
            }

            return true;
        }

        foreach (var directory in settings.ProgramDirectories)
        {
            if (IsUnder(path, directory))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Laufwerkspfad ohne 8.3-Kurznamen.</summary>
    internal static bool IsPlainPath(string path)
    {
        if (path.Length < 3 || path[1] != ':' || path[2] != '\\')
        {
            return false;
        }

        for (var i = path.IndexOf('~', StringComparison.Ordinal); i >= 0; i = path.IndexOf('~', i + 1))
        {
            if (i + 1 < path.Length && char.IsAsciiDigit(path[i + 1]))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsUnder(string path, string directory)
    {
        var folder = directory.AsSpan().TrimEnd('\\');
        return folder.Length > 0 && path.Length > folder.Length && path[folder.Length] == '\\' && path.AsSpan().StartsWith(folder, Ignore);
    }

    /// <summary>Name einer .exe ohne Endung, sonst leer.</summary>
    internal static string ProgramName(string? path) =>
        path is not null && path.EndsWith(".exe", Ignore) ? path[(path.LastIndexOf('\\') + 1)..^4].ToLowerInvariant() : "";

    private static bool IsTool(string path) => Tools.Contains(ProgramName(path));

    /// <summary>Das Werkzeug laut Versionsressource, sonst <see langword="null"/>.</summary>
    internal static string? OriginalTool(ProcessInfo info)
    {
        if (info.Inspection?.OriginalName is not { } original)
        {
            return null;
        }

        var name = original.ToLowerInvariant();
        name = name.EndsWith(".mui", StringComparison.Ordinal) ? name[..^4] : name;
        // .NET-Programme wie pwsh nennen dort ihre DLL.
        name = name.EndsWith(".exe", StringComparison.Ordinal) || name.EndsWith(".dll", StringComparison.Ordinal) ? name[..^4] : name;
        return Tools.Contains(name) ? name : null;
    }

    private static bool IsAllowed(string hash, AnalysisSettings settings) =>
        settings.AllowedSha256.Any(allowed => allowed.Equals(hash, Ignore));
}
