namespace OpenSentinel.Analysis;

/// <summary>Art der ausgelesenen Computerdaten.</summary>
public enum SystemDataKind
{
    Processor,
    Memory,

    /// <summary>BIOS, Mainboard, Seriennummern, Datenträger, Grafik.</summary>
    Firmware,
    Tpm,
    Users,
    Location,
    Network,

    /// <summary>Defender, Firewall, Virenschutz, BitLocker.</summary>
    Security,
    VirtualMachine,
    OperatingSystem,
}

/// <summary>
/// Ordnet gelesene Registry-Schlüssel, abgefragte WMI-Klassen und Auskunftsprogramme den Computerdaten zu.
/// Verglichen wird an Pfadgrenzen; <c>Wow6432Node</c> wird übergangen, <c>ControlSetNNN</c> gilt wie
/// <c>CurrentControlSet</c>. Nur gezielte Schlüssel, die nicht jedes Programm beim Start liest.
/// </summary>
public static class SystemDataClassifier
{
    private const StringComparison Ignore = StringComparison.OrdinalIgnoreCase;
    private const string Current = "CurrentControlSet";
    private const string Location = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
    private const string ProfileList = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string Cryptography = @"SOFTWARE\Microsoft\Cryptography";

    // Unter HKLM. Schlüssel und alles darunter.
    private static readonly (string Key, SystemDataKind Kind)[] MachineKeys =
    [
        (@"HARDWARE\DESCRIPTION\System\CentralProcessor", SystemDataKind.Processor),
        (@"HARDWARE\DESCRIPTION\System\BIOS", SystemDataKind.Firmware),
        (@"SYSTEM\CurrentControlSet\Control\SystemInformation", SystemDataKind.Firmware),
        (@"SYSTEM\CurrentControlSet\Services\Disk\Enum", SystemDataKind.Firmware),
        (@"SYSTEM\CurrentControlSet\Services\TPM", SystemDataKind.Tpm),
        (@"SOFTWARE\Microsoft\Tpm", SystemDataKind.Tpm),
        (@"SAM\SAM\Domains\Account\Users", SystemDataKind.Users),
        (Location, SystemDataKind.Location),
        (@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles", SystemDataKind.Network),
        (@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces", SystemDataKind.Network),
        (@"SOFTWARE\Microsoft\Windows Defender", SystemDataKind.Security),
        (@"SOFTWARE\Policies\Microsoft\Windows Defender", SystemDataKind.Security),
        (@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy", SystemDataKind.Security),
        (@"SOFTWARE\Microsoft\Security Center\Provider", SystemDataKind.Security),
        (@"SOFTWARE\Policies\Microsoft\FVE", SystemDataKind.Security),
        (@"SYSTEM\CurrentControlSet\Control\BitLocker", SystemDataKind.Security),
        (@"SYSTEM\CurrentControlSet\Control\BitLockerStatus", SystemDataKind.Security),
        (@"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", SystemDataKind.VirtualMachine),
        (@"SYSTEM\CurrentControlSet\Services\VBoxGuest", SystemDataKind.VirtualMachine),
        (@"SOFTWARE\Oracle\VirtualBox Guest Additions", SystemDataKind.VirtualMachine),
        (@"SOFTWARE\VMware, Inc.\VMware Tools", SystemDataKind.VirtualMachine),
    ];

    private static readonly Dictionary<string, SystemDataKind> Classes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Win32_Processor"] = SystemDataKind.Processor,
        ["Win32_PhysicalMemory"] = SystemDataKind.Memory,
        ["Win32_PhysicalMemoryArray"] = SystemDataKind.Memory,
        ["Win32_BIOS"] = SystemDataKind.Firmware,
        ["Win32_BaseBoard"] = SystemDataKind.Firmware,
        ["Win32_SystemEnclosure"] = SystemDataKind.Firmware,
        ["Win32_ComputerSystemProduct"] = SystemDataKind.Firmware,
        ["Win32_DiskDrive"] = SystemDataKind.Firmware,
        ["Win32_PhysicalMedia"] = SystemDataKind.Firmware,
        ["Win32_VideoController"] = SystemDataKind.Firmware,
        ["Win32_Tpm"] = SystemDataKind.Tpm,
        ["Win32_UserAccount"] = SystemDataKind.Users,
        ["Win32_Account"] = SystemDataKind.Users,
        ["Win32_Group"] = SystemDataKind.Users,
        ["Win32_GroupUser"] = SystemDataKind.Users,
        ["Win32_UserProfile"] = SystemDataKind.Users,
        ["Win32_NetworkAdapter"] = SystemDataKind.Network,
        ["Win32_NetworkAdapterConfiguration"] = SystemDataKind.Network,
        ["MSFT_NetAdapter"] = SystemDataKind.Network,
        ["MSFT_NetIPAddress"] = SystemDataKind.Network,
        ["MSFT_MpComputerStatus"] = SystemDataKind.Security,
        ["MSFT_MpPreference"] = SystemDataKind.Security,
        ["AntiVirusProduct"] = SystemDataKind.Security,
        ["AntiSpywareProduct"] = SystemDataKind.Security,
        ["FirewallProduct"] = SystemDataKind.Security,
        ["Win32_EncryptableVolume"] = SystemDataKind.Security,
        ["Win32_ComputerSystem"] = SystemDataKind.OperatingSystem,
        ["Win32_OperatingSystem"] = SystemDataKind.OperatingSystem,

        // Oberklassen liefern dieselben Angaben.
        ["CIM_Processor"] = SystemDataKind.Processor,
        ["CIM_PhysicalMemory"] = SystemDataKind.Memory,
        ["CIM_Chip"] = SystemDataKind.Memory,
        ["CIM_BIOSElement"] = SystemDataKind.Firmware,
        ["CIM_Card"] = SystemDataKind.Firmware,
        ["CIM_Chassis"] = SystemDataKind.Firmware,
        ["CIM_DiskDrive"] = SystemDataKind.Firmware,
        ["CIM_PCVideoController"] = SystemDataKind.Firmware,
        ["CIM_VideoController"] = SystemDataKind.Firmware,
        ["CIM_NetworkAdapter"] = SystemDataKind.Network,
        ["CIM_UnitaryComputerSystem"] = SystemDataKind.OperatingSystem,
        ["CIM_ComputerSystem"] = SystemDataKind.OperatingSystem,
        ["CIM_OperatingSystem"] = SystemDataKind.OperatingSystem,
    };

    private static readonly Dictionary<string, SystemDataKind[]> Tools = new(StringComparer.OrdinalIgnoreCase)
    {
        ["systeminfo"] =
        [
            SystemDataKind.Processor, SystemDataKind.Memory, SystemDataKind.Firmware, SystemDataKind.Network,
            SystemDataKind.VirtualMachine, SystemDataKind.OperatingSystem,
        ],
        ["msinfo32"] =
        [
            SystemDataKind.Processor, SystemDataKind.Memory, SystemDataKind.Firmware, SystemDataKind.Network,
            SystemDataKind.OperatingSystem,
        ],
        ["dxdiag"] = [SystemDataKind.Processor, SystemDataKind.Memory, SystemDataKind.Firmware, SystemDataKind.OperatingSystem],
        ["ipconfig"] = [SystemDataKind.Network],
        ["getmac"] = [SystemDataKind.Network],
        ["arp"] = [SystemDataKind.Network],
        ["netsh"] = [SystemDataKind.Network],
        ["whoami"] = [SystemDataKind.Users],
        ["quser"] = [SystemDataKind.Users],
        ["manage-bde"] = [SystemDataKind.Security],
        ["tpmtool"] = [SystemDataKind.Tpm],
    };

    /// <summary>Art der Daten eines gelesenen Werts, sonst <see langword="null"/>. Ohne Allokation.</summary>
    public static SystemDataKind? Registry(string path, string valueName)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(valueName);
        if (path.StartsWith(@"HKU\", Ignore))
        {
            var user = path.AsSpan(4);
            Segment(ref user);
            return Under(user, Location, out _) ? SystemDataKind.Location : null;
        }

        if (!path.StartsWith(@"HKLM\", Ignore))
        {
            return null;
        }

        var key = path.AsSpan(5);
        foreach (var (pattern, kind) in MachineKeys)
        {
            if (Under(key, pattern, out _))
            {
                return kind;
            }
        }

        // Nur die Konten: Die Werte der Liste selbst braucht jedes Programm für gemeinsame Ordner.
        if (Under(key, ProfileList, out var profile))
        {
            return Segment(ref profile).StartsWith("S-1-5-21-", Ignore) ? SystemDataKind.Users : null;
        }

        return valueName.Equals("MachineGuid", Ignore) && Under(key, Cryptography, out var rest) && rest.IsEmpty
            ? SystemDataKind.OperatingSystem
            : null;
    }

    /// <summary>
    /// Die abgefragte Klasse aus dem Operationstext von WMI, etwa „… ExecQuery - root\cimv2 : select * from
    /// Win32_Processor“, in fester Schreibweise; sonst <see langword="null"/>. Vom Text wird sonst nichts behalten.
    /// </summary>
    public static string? QueriedClass(string operation)
    {
        ArgumentNullException.ThrowIfNull(operation);
        var query = operation.Contains("ExecQuery", StringComparison.Ordinal);
        if (!query && !operation.Contains("GetObject", StringComparison.Ordinal)
            && !operation.Contains("CreateInstanceEnum", StringComparison.Ordinal))
        {
            return null;
        }

        var start = operation.IndexOf(" : ", StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var text = operation.AsSpan(start + 3);
        if (query)
        {
            // Die Klasse hinter „from“ oder „associators of {“, nicht Namen in der Bedingung.
            var word = Word(ref text);
            while (!word.IsEmpty && !word.Equals("from", Ignore) && !word.Equals("of", Ignore))
            {
                word = Word(ref text);
            }
        }

        return Classes.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(Word(ref text), out var name, out _) ? name : null;
    }

    public static SystemDataKind? Class(string className) => Classes.TryGetValue(className, out var kind) ? kind : null;

    /// <summary>Was ein Auskunftsprogramm ausliest; leer, wenn es keines ist.</summary>
    public static IReadOnlyList<SystemDataKind> Tool(string toolName, string? commandLine)
    {
        ArgumentNullException.ThrowIfNull(toolName);
        if (toolName.Equals("net", Ignore))
        {
            return commandLine is not null && CommandPatterns.Arguments(commandLine, staysQuoted: false) is [var first, ..]
                && (first.Equals("user", Ignore) || first.Equals("localgroup", Ignore))
                ? [SystemDataKind.Users]
                : [];
        }

        return Tools.GetValueOrDefault(toolName) ?? [];
    }

    public static string Name(SystemDataKind kind) => kind switch
    {
        SystemDataKind.Processor => "Prozessor",
        SystemDataKind.Memory => "Arbeitsspeicher",
        SystemDataKind.Firmware => "Firmware und Hardware",
        SystemDataKind.Tpm => "TPM",
        SystemDataKind.Users => "Benutzerkonten",
        SystemDataKind.Location => "Standort",
        SystemDataKind.Network => "Netzwerk",
        SystemDataKind.Security => "Sicherheitsstatus",
        SystemDataKind.VirtualMachine => "virtuelle Maschine",
        SystemDataKind.OperatingSystem => "Betriebssystem",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static bool Under(ReadOnlySpan<char> path, ReadOnlySpan<char> pattern, out ReadOnlySpan<char> rest)
    {
        rest = default;
        while (!pattern.IsEmpty)
        {
            var expected = Segment(ref pattern);
            var part = Segment(ref path);
            while (part.Equals("Wow6432Node", Ignore))
            {
                part = Segment(ref path);
            }

            if (!part.Equals(expected, Ignore) && !(expected.SequenceEqual(Current) && IsControlSet(part)))
            {
                return false;
            }
        }

        rest = path;
        return true;
    }

    // Der nächste Schlüsselname; der Pfad beginnt danach dahinter.
    private static ReadOnlySpan<char> Segment(ref ReadOnlySpan<char> path)
    {
        var end = path.IndexOf('\\');
        var segment = end < 0 ? path : path[..end];
        path = end < 0 ? default : path[(end + 1)..];
        return segment;
    }

    // Das nächste Wort aus Buchstaben, Ziffern und „_“; leer am Ende.
    private static ReadOnlySpan<char> Word(ref ReadOnlySpan<char> text)
    {
        var start = 0;
        while (start < text.Length && !IsWord(text[start]))
        {
            start++;
        }

        var end = start;
        while (end < text.Length && IsWord(text[end]))
        {
            end++;
        }

        var word = text[start..end];
        text = text[end..];
        return word;

        static bool IsWord(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';
    }

    private static bool IsControlSet(ReadOnlySpan<char> part) =>
        part.Length == 13 && part.StartsWith("ControlSet", Ignore) && part[10..].IndexOfAnyExceptInRange('0', '9') < 0;
}
