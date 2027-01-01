using System.Globalization;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.UnitTests;

/// <summary>Programmprüfung eines Testprozesses.</summary>
internal enum Sig
{
    Pending,
    Unsigned,
    Valid,
}

/// <summary>Füttert einen Analyzer; Zeiten sind Sekunden nach <see cref="T0"/>.</summary>
internal sealed class Scenario
{
    public static readonly DateTime T0 = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

    public const string User = @"C:\Users\a";
    public const string Docs = User + @"\Documents";
    public const string Zip = User + @"\AppData\Local\Temp\x.zip";
    public const string Ip = "93.184.216.34";

    private static readonly HashSet<string> SystemLibraries =
        new(["version.dll", "winmm.dll", "dbghelp.dll", "vcruntime140.dll"], StringComparer.OrdinalIgnoreCase);

    private int _port = 50_000;

    public Scenario(DateTime? startUtc = null, IEnumerable<BaselineEntry>? baseline = null, bool reportSigned = false)
    {
        StartUtc = startUtc ?? T0.AddMinutes(-10);
        Analyzer = new BehaviorAnalyzer(Settings with { ReportSignedSystemProfiling = reportSigned }, baseline ?? [], StartUtc);
    }

    public static AnalysisSettings Settings { get; } = new(
        9999,
        @"C:\Windows",
        [@"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData\Microsoft\Windows Defender"],
        new HashSet<string> { "ALLOWED" },
        SystemLibraries.Contains);

    /// <summary>
    /// Lernstand eines Programms, das seit 30 Tagen bekannt ist und alle Computerdaten schon gelesen hat. Nur für
    /// Pfade ohne Versionsnummern.
    /// </summary>
    public static IEnumerable<BaselineEntry> Familiar(string program)
    {
        var key = program.ToLowerInvariant();
        var seen = T0.AddDays(-30);
        yield return new(BaselineKind.KnownProgram, key, "", seen, seen);
        foreach (var kind in Enum.GetValues<SystemDataKind>())
        {
            yield return new(BaselineKind.ProgramSystemData, key, ((int)kind).ToString(CultureInfo.InvariantCulture), seen, seen);
        }
    }

    public DateTime StartUtc { get; }

    public BehaviorAnalyzer Analyzer { get; }

    /// <summary>Der letzte gemeldete Stand je Warnung.</summary>
    public Dictionary<Guid, Alert> Alerts { get; } = [];

    public static DateTime At(double seconds) => T0.AddSeconds(seconds);

    public static ProcessInfo Info(
        int pid, string path, Sig sig = Sig.Unsigned, ProcessInfo? parent = null, double created = 0, string? commandLine = null,
        string signer = "Hersteller", string? originalName = null) => new()
        {
            Key = new ProcessKey(pid, At(created)),
            ImagePath = path,
            ParentKey = parent?.Key,
            ParentAttribution = parent is null ? AttributionQuality.Unknown : AttributionQuality.Exact,
            CommandLine = commandLine,
            Inspection = sig switch
            {
                Sig.Pending => null,
                Sig.Unsigned => new FileInspection("H-" + path, SignatureStatus.NotSigned, null, null, true),
                _ => new FileInspection("H-" + path, SignatureStatus.Valid, signer, null, true, originalName),
            },
        };

    public ProcessInfo Process(
        int pid, string path, Sig sig = Sig.Unsigned, ProcessInfo? parent = null, double created = 0, string? commandLine = null,
        string signer = "Hersteller", string? originalName = null)
    {
        var info = Info(pid, path, sig, parent, created, commandLine, signer, originalName);
        Analyzer.Observe(info);
        return info;
    }

    public void File(
        ProcessInfo process, double at, string path, FileCategory category, FileCounters counters, string newPath = "") =>
        Analyzer.ObserveFile(process.Key, At(at), At(at), path, newPath, category, counters, AttributionQuality.Exact);

    public void Read(
        ProcessInfo process, double at, string path, FileCategory category = FileCategory.Document, long bytes = 1000) =>
        File(process, at, path, category, new FileCounters { Reads = 1, BytesRead = bytes });

    public void ReadDocuments(ProcessInfo process, double at, int count, string folder = Docs, long bytes = 1000)
    {
        for (var i = 0; i < count; i++)
        {
            Read(process, at + (i * 0.01), $@"{folder}\datei{i}.docx", bytes: bytes);
        }
    }

    public void Write(ProcessInfo process, double at, string path = Zip, FileCategory category = FileCategory.Archive, long bytes = 20_000) =>
        File(process, at, path, category, new FileCounters { Creates = 1, Writes = 1, BytesWritten = bytes });

    public NetworkConnection Connection(
        ProcessInfo process, double at, long sent, string ip = Ip, string? host = null, long received = 0, int? port = null,
        ConnectionDirection direction = ConnectionDirection.Outbound, double? first = null) => new(
            process.Key.ProcessId, process.Key.CreatedUtc, At(first ?? at), NetworkProtocol.Tcp, "192.168.1.2", port ?? _port++,
            ip, 443, AttributionQuality.Exact, direction, At(first ?? at), At(at), null, false, sent, received, 1, 1, host);

    public void Send(ProcessInfo process, double at, long sent, string ip = Ip, string? host = null, long received = 0) =>
        Analyzer.Observe(Connection(process, at, sent, ip, host, received));

    public void Registry(ProcessInfo process, double at, string path, string valueName, RegistryCategory category) =>
        Analyzer.ObserveRegistry(
            process.Key, At(at), path, valueName, category, new RegistryCounters { SetValues = 1 }, AttributionQuality.Exact);

    public void Autostart(ProcessInfo process, double at) =>
        Registry(process, at, @"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run", "x", RegistryCategory.Autostart);

    public void DisableDefender(ProcessInfo process, double at) =>
        Registry(process, at, @"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", RegistryCategory.Defender);

    public void Module(ProcessInfo process, double at, string path) =>
        Analyzer.Observe(new ModuleLoad(process.Key.ProcessId, At(at), path), process.Key, AttributionQuality.Exact);

    public const string CpuKey = @"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0";
    public const string TpmKey = @"HKLM\SYSTEM\ControlSet001\Services\TPM\WMI";
    public const string UsersKey = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001";
    public const string NetworkKey = @"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{a}";

    public void RegistryRead(ProcessInfo process, double at, string path, string valueName = "x") =>
        Analyzer.ObserveRegistry(
            process.Key, At(at), path, valueName, RegistryCategory.Other, new RegistryCounters { ReadValues = 1 },
            AttributionQuality.Exact);

    /// <summary>Vier Arten von Computerdaten, je eine Sekunde nacheinander.</summary>
    public void Profile(ProcessInfo process, double at)
    {
        RegistryRead(process, at, CpuKey);
        RegistryRead(process, at + 1, TpmKey);
        RegistryRead(process, at + 2, UsersKey);
        RegistryRead(process, at + 3, NetworkKey);
    }

    public void Wmi(ProcessInfo process, double at, string className) =>
        Analyzer.Observe(
            new WmiAccess(process.Key.ProcessId, process.Key.CreatedUtc, At(at), className), process.Key, AttributionQuality.Exact);

    public IReadOnlyList<Alert> Evaluate(double at)
    {
        var alerts = Analyzer.Evaluate(At(at));
        foreach (var alert in alerts)
        {
            Alerts[alert.Id] = alert;
        }

        return alerts;
    }

    public Alert Single(double at = 120)
    {
        Evaluate(at);
        return Assert.Single(Alerts.Values);
    }

    public static IndicatorKind[] Indicators(Alert alert) =>
        [.. alert.Steps.Where(step => step.Indicator is not null).Select(step => step.Indicator!.Value).Order()];
}
