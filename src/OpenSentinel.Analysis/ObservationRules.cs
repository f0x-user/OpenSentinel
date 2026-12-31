using OpenSentinel.Core.Activity;

namespace OpenSentinel.Analysis;

/// <summary>Welche Datei-, Registry- und Befehlsmerkmale zählen.</summary>
internal static class ObservationRules
{
    private const StringComparison Ignore = StringComparison.OrdinalIgnoreCase;
    private const string StartupFolder = @"\Start Menu\Programs\Startup\";

    private static readonly string[] ArchiveExtensions = [".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso"];

    private static readonly string[] DataExtensions =
        [".txt", ".json", ".xml", ".csv", ".log", ".dat", ".html", ".htm", ".ini", ".db", ".sqlite", ".bin", ".tmp"];

    private static readonly string[] NotPersonal =
        [@"\AppData\", @"\node_modules\", @"\.git\", @"\.nuget\", @"\$Recycle.Bin\", @"\ProgramData\"];

    private static readonly HashSet<string> SecurityValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
        "DisableIOAVProtection", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "TamperProtection",
        "SpynetReporting", "SubmitSamplesConsent", "EnableFirewall", "DoNotAllowExceptions", "EnableLUA",
        "ConsentPromptBehaviorAdmin", "RunAsPPL", "LimitBlankPasswordUse",
    };

    // Welche Datei ein Dienst ausführt oder nachlädt und ob er von selbst startet.
    private static readonly HashSet<string> ServiceStartValues =
        new(
            [
                "ImagePath", "ServiceDll", "FailureCommand", "Start", "Library", "LibraryPath", "DllName", "DllPath", "ProviderPath",
                "AutodialDLL", "ServerLevelPluginDll",
            ],
            StringComparer.OrdinalIgnoreCase);

    private static readonly string[] SecurityServices = ["WinDefend", "WdFilter", "mpssvc"];

    public static bool IsArchive(string path)
    {
        foreach (var extension in ArchiveExtensions)
        {
            if (path.EndsWith(extension, Ignore))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Dateien, in denen Angaben zwischengespeichert werden können.</summary>
    public static bool IsDataFile(string path)
    {
        foreach (var extension in DataExtensions)
        {
            if (path.EndsWith(extension, Ignore))
            {
                return true;
            }
        }

        return IsArchive(path);
    }

    public static bool IsStartupFile(string path) => path.Contains(StartupFolder, Ignore);

    public static bool IsPersonalCategory(FileCategory category) =>
        category is FileCategory.Document or FileCategory.Pdf or FileCategory.Image or FileCategory.KnowledgeBase;

    public static bool IsPersonalPath(string path, AnalysisSettings settings)
    {
        foreach (var part in NotPersonal)
        {
            if (path.Contains(part, Ignore))
            {
                return false;
            }
        }

        return !ProgramClassifier.IsProtectedLocation(path, settings);
    }

    public static bool IsSecurityChange(string path, string valueName, RegistryCategory category, RegistryCounters counters)
    {
        if (counters.SetValues > 0 && valueName.Equals("Start", Ignore))
        {
            var key = path + @"\";
            if (SecurityServices.Any(service => key.Contains($@"\Services\{service}\", Ignore)))
            {
                return true;
            }
        }

        return category is RegistryCategory.Defender or RegistryCategory.Firewall or RegistryCategory.SecurityPolicy
            && (counters.SetValues > 0 || counters.DeleteValues > 0 || counters.Deletes > 0)
            && (SecurityValues.Contains(valueName) || (path + @"\").Contains(@"\Windows Defender\Exclusions\", Ignore));
    }

    public static bool IsAutostartChange(string path, string valueName, RegistryCategory category, RegistryCounters counters) =>
        category is RegistryCategory.Autostart or RegistryCategory.Service or RegistryCategory.ScheduledTask
        // „Anlegen“ öffnet meist nur einen vorhandenen Schlüssel; wirksam wird ein Autostart erst durch einen Wert.
        && counters.SetValues > 0
        && !path.Contains(@"\Explorer\StartupApproved", Ignore)
        && (category != RegistryCategory.Service || ServiceStartValues.Contains(valueName));

    /// <summary>Laufzeitdateien, die Programme üblicherweise selbst mitbringen.</summary>
    public static bool IsRedistributable(string name) =>
        name.StartsWith("msvcp", Ignore) || name.StartsWith("vcruntime", Ignore) || name.StartsWith("ucrtbase", Ignore)
        || name.StartsWith("concrt", Ignore) || name.StartsWith("vcomp", Ignore) || name.StartsWith("mfc", Ignore)
        || name.StartsWith("api-ms-win-", Ignore) || name.StartsWith("d3dcompiler_", Ignore) || name.StartsWith("dbghelp", Ignore)
        || name.StartsWith("dbgcore", Ignore) || name.StartsWith("msdia", Ignore);
}
