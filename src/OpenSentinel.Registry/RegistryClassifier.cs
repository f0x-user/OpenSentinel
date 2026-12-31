using OpenSentinel.Core.Activity;

namespace OpenSentinel.RegistryMonitoring;

/// <summary>
/// Ordnet Schlüssel und Wert einer sicherheitsrelevanten Kategorie zu. Verglichen wird an Pfadgrenzen;
/// <c>Wow6432Node</c> wird übergangen, <c>ControlSetNNN</c> gilt wie <c>CurrentControlSet</c>.
/// </summary>
public static class RegistryClassifier
{
    private const string Version = @"Microsoft\Windows\CurrentVersion\";
    private const string NtVersion = @"Microsoft\Windows NT\CurrentVersion\";

    public static RegistryCategory Classify(string path, string valueName)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(valueName);
        var key = Normalize(path);

        if (IsAutostart(key, valueName))
        {
            return RegistryCategory.Autostart;
        }

        if (Has(key, @"CurrentControlSet\Services\SharedAccess")
            || Has(key, @"Policies\Microsoft\WindowsFirewall"))
        {
            return RegistryCategory.Firewall;
        }

        if (Has(key, @"Microsoft\Windows Defender"))
        {
            return RegistryCategory.Defender;
        }

        if (Has(key, @"Schedule\TaskCache"))
        {
            return RegistryCategory.ScheduledTask;
        }

        if (Has(key, Version + @"Policies\System")
            || Has(key, @"CurrentControlSet\Control\Lsa")
            || Has(key, @"CurrentControlSet\Control\SafeBoot")
            || Has(key, @"Policies\Microsoft\Windows")
            || key.StartsWith(@"\HKLM\SAM\", StringComparison.OrdinalIgnoreCase)
            || key.StartsWith(@"\HKLM\SECURITY\", StringComparison.OrdinalIgnoreCase))
        {
            return RegistryCategory.SecurityPolicy;
        }

        // Erst ein Schlüssel unterhalb von „Services“ ist ein Dienst.
        const string Services = @"\CurrentControlSet\Services\";
        var start = key.IndexOf(Services, StringComparison.OrdinalIgnoreCase);
        return start >= 0 && start + Services.Length < key.Length ? RegistryCategory.Service : RegistryCategory.Other;
    }

    private static bool IsAutostart(string key, string valueName) =>
        Has(key, Version + "Run")
        || Has(key, Version + "RunOnce")
        || Has(key, Version + "RunOnceEx")
        || Has(key, Version + "RunServices")
        || Has(key, Version + "RunServicesOnce")
        || Has(key, Version + @"Policies\Explorer\Run")
        || Has(key, Version + @"Explorer\StartupApproved")
        || Has(key, @"Microsoft\Active Setup")
        || Has(key, NtVersion + "Image File Execution Options")
        || (Has(key, NtVersion + "Winlogon") && IsOne(valueName, "Shell", "Userinit"))
        || (Has(key, NtVersion + "Windows") && IsOne(valueName, "AppInit_DLLs", "LoadAppInit_DLLs"));

    private static bool IsOne(string value, params string[] names) => names.Contains(value, StringComparer.OrdinalIgnoreCase);

    // Schlüssel und Muster sind von „\“ umschlossen, damit nur ganze Namen treffen.
    private static bool Has(string key, string part) => key.Contains($@"\{part}\", StringComparison.OrdinalIgnoreCase);

    private static string Normalize(string path)
    {
        var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries)
            .Where(part => !part.Equals("Wow6432Node", StringComparison.OrdinalIgnoreCase))
            .Select(part => IsControlSet(part) ? "CurrentControlSet" : part);
        return $@"\{string.Join('\\', parts)}\";
    }

    private static bool IsControlSet(string part) =>
        part.Length == 13
        && part.StartsWith("ControlSet", StringComparison.OrdinalIgnoreCase)
        && part.AsSpan(10).IndexOfAnyExceptInRange('0', '9') < 0;
}
