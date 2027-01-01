using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UnitTests;

/// <summary>Erfundene, aber wirklichkeitsnahe Antworten für Tests und Bildschirmfotos.</summary>
internal static class SampleData
{
    public static readonly DateTime Now = new(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);

    public const string LongPath =
        @"C:\Users\Jürgen Müller\AppData\Local\Programs\Büro-Werkzeuge\Zusammenführung und Übertragung\version-12.4.1\bin\übertragungsdienst.exe";

    public const string ServicePath = @"C:\Program Files\OpenSentinel\OpenSentinel.Service.exe";

    public static ProcessKey Key(int pid) => new(pid, Now.AddMinutes(-90).AddSeconds(pid % 60));

    public static StatusResponse Status(
        MonitoringState monitoring = MonitoringState.Running,
        string revision = "1",
        int openHigh = 1,
        IReadOnlyList<SourceStatus>? sources = null,
        bool reportSigned = false) => new(
            PipeProtocol.Version, "0.1.0", Now.AddHours(-26), monitoring,
            sources ??
            [
                new(GapSource.Process, true), new(GapSource.File, true), new(GapSource.Registry, true),
                new(GapSource.Network, true), new(GapSource.Modules, true), new(GapSource.Wmi, true),
            ],
            true, 2, reportSigned, false, 14, 312L * 1024 * 1024, 2048L * 1024 * 1024, 214, 3,
            [
                new(RiskLevel.Information, 4, 9), new(RiskLevel.Low, 2, 5), new(RiskLevel.Medium, 1, 3),
                new(RiskLevel.High, openHigh, 2), new(RiskLevel.Critical, openHigh, 1),
            ],
            revision,
            ServicePath);

    public static AlertSummary Alert(
        int number, RiskLevel level, DateTime? acknowledged = null, string? title = null, string? program = null) => new(
            new Guid(number, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]), Now.AddMinutes(-60 - number), Now.AddMinutes(-number * 7), level,
            Confidence.Medium, L(title ?? Title(level)), 4000 + number, program ?? LongPath,
            L("Liest viele persönliche Dateien und überträgt danach Daten an ein bisher unbekanntes Ziel."), acknowledged);

    private static LocalText L(string text) => LocalText.Literal(text);

    public static IReadOnlyList<AlertSummary> Alerts() =>
    [
        Alert(1, RiskLevel.Critical),
        Alert(2, RiskLevel.High, title: "Archiv nach dem Lesen vieler Dokumente", program: @"C:\Tools\packer.exe"),
        Alert(3, RiskLevel.Medium, program: @"C:\Program Files\Beispiel\sync.exe"),
        Alert(4, RiskLevel.Low, program: @"C:\Users\Jürgen Müller\Downloads\Einrichtung.exe"),
        Alert(5, RiskLevel.Information, Now.AddMinutes(-3), program: @"C:\Windows\explorer.exe"),
    ];

    private static string Title(RiskLevel level) => level switch
    {
        RiskLevel.Critical => "Persönliche Dokumente gelesen und übertragen",
        RiskLevel.High => "Zugriff auf gespeicherte Zugangsdaten",
        RiskLevel.Medium => "Ungewöhnlich große Übertragung",
        RiskLevel.Low => "Neues Programm mit Autostart",
        _ => "Erster Start eines Programms",
    };

    public static AlertDetailsResponse Details(Guid id, DateTime? acknowledged = null)
    {
        var summary = Alerts().FirstOrDefault(alert => alert.Id == id) ?? Alert(1, RiskLevel.Critical);
        var process = Key(summary.ProcessId);
        return new AlertDetailsResponse(
            new Alert(
                id, summary.CreatedUtc, summary.CreatedUtc, summary.LastUtc, summary.Level, summary.Confidence, 80, summary.Title,
                process, summary.Program, summary.Reason,
                [
                    new(summary.CreatedUtc, StatementKind.Observation, IndicatorKind.ManyPersonalFiles, 30, process,
                        summary.Program, L("57 persönliche Dateien zum Lesen angefordert."),
                        [@"C:\Users\Jürgen Müller\Dokumente\Verträge\Mietvertrag 2026.pdf", @"C:\Users\Jürgen Müller\Dokumente\Steuer\Übersicht.xlsx"],
                        57, null, null, AttributionQuality.Exact),
                    new(summary.LastUtc, StatementKind.Inference, IndicatorKind.UploadAfterRead, 40, process,
                        summary.Program, L("Kurz danach Daten an ein neues Ziel gesendet."), [], 0,
                        "ablage.beispiel.invalid (203.0.113.10:443)", 18_734_112, AttributionQuality.Inferred),
                    new(summary.LastUtc, StatementKind.Hypothesis, null, 0, null, summary.Program,
                        L("Möglicherweise wurden die gelesenen Dokumente übertragen."), [], 0, null, null, AttributionQuality.Unknown),
                ],
                [L("Der Inhalt der Übertragung ist nicht bekannt."), L("Eine Leseanforderung beweist nicht, dass der Inhalt verwendet wurde.")],
                2),
            acknowledged);
    }

    public static ProcessSummary Process(int pid, int? parent, string? path, bool? elevated = false) => new(
        Key(pid), parent is { } id ? Key(id) : null, path, elevated, path is null ? null : SignatureStatus.Valid,
        path is null ? null : "Beispiel Software GmbH");

    public static ProcessesResponse Processes() => new(
    [
        Process(4, null, null),
        Process(600, 4, @"C:\Windows\System32\services.exe", true),
        Process(912, 600, @"C:\Windows\System32\svchost.exe", true),
        Process(2400, null, @"C:\Windows\explorer.exe"),
        Process(4001, 2400, LongPath),
        Process(5120, 2400, @"C:\Program Files\Beispiel\editor.exe"),
        Process(5300, 5120, @"C:\Program Files\Beispiel\hilfsprozess.exe"),
        Process(6200, 2400, @"C:\Tools\packer.exe"),
    ], false);

    public static ProcessDetailsResponse ProcessDetails(ProcessKey key)
    {
        ActivityKey Entry(string path, string value = "", bool summary = false) =>
            new(key.ProcessId, key.CreatedUtc, Now.AddMinutes(-5), path, "", value, AttributionQuality.Exact, summary);
        return new ProcessDetailsResponse(
            new ProcessInfo
            {
                Key = key,
                ParentKey = Key(2400),
                ParentAttribution = AttributionQuality.Exact,
                SessionId = 1,
                IsElevated = false,
                ImagePath = LongPath,
                CommandLine = "\"" + LongPath + "\" --abgleich --ziel ablage.beispiel.invalid",
                Inspection = new FileInspection(
                    new string('a', 64), SignatureStatus.Valid, "Beispiel Software GmbH", null, true),
            },
            [
                new(key.ProcessId, key.CreatedUtc, Now.AddMinutes(-4), NetworkProtocol.Tcp, "192.168.1.20", 50100, "203.0.113.10", 443,
                    AttributionQuality.Exact, ConnectionDirection.Outbound, Now.AddMinutes(-4), Now.AddMinutes(-2), null, false,
                    18_734_112, 5120, 1300, 40, "ablage.beispiel.invalid"),
            ],
            [new(key.ProcessId, key.CreatedUtc, Now.AddMinutes(-5), "ablage.beispiel.invalid", 1, 0, AttributionQuality.Exact, "203.0.113.10", 2)],
            [
                new(Entry(@"C:\Users\Jürgen Müller\Dokumente\Verträge\Mietvertrag 2026.pdf"), FileCategory.Pdf,
                    new FileCounters { Opens = 1, Reads = 3, BytesRead = 40_000 }),
                new(Entry("", summary: true), FileCategory.Document, new FileCounters { Reads = 420 }),
            ],
            [
                new(Entry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Abgleich"), RegistryCategory.Autostart,
                    new RegistryCounters { SetValues = 1 }),
            ],
            true);
    }

    public static TimelineResponse Timeline() => new(
    [
        Entry(1, TimelineKind.Alert, "Warnung", "Persönliche Dokumente gelesen und übertragen", "Liest viele Dateien.")
            with { Level = RiskLevel.Critical, AlertId = Alert(1, RiskLevel.Critical).Id },
        Entry(2, TimelineKind.Connection, "TCP ausgehend", "ablage.beispiel.invalid (203.0.113.10:443)",
            "18.734.112 Bytes gesendet, 5.120 empfangen") with { Attribution = AttributionQuality.Exact },
        Entry(3, TimelineKind.Dns, "DNS-Anfrage", "ablage.beispiel.invalid", "203.0.113.10") with { Attribution = AttributionQuality.Exact },
        Entry(4, TimelineKind.File, "Lesen angefordert", @"C:\Users\Jürgen Müller\Dokumente\Verträge\Mietvertrag 2026.pdf",
            "40.000 Bytes gelesen") with { Attribution = AttributionQuality.Inferred },
        Entry(5, TimelineKind.Registry, "Wert gesetzt", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Wert „Abgleich“")
            with { Attribution = AttributionQuality.Exact },
        Entry(6, TimelineKind.ProcessStart, "Gestartet", LongPath, "\"" + LongPath + "\" --abgleich"),
        new(Now.AddMinutes(-20), TimelineKind.Gap, null, null, null, L("Überwachungslücke"), L("Netzwerk"), L("Ereignisse verloren. Anzahl: 12"),
            null, null, null),
    ], true);

    private static TimelineEntry Entry(int minutes, TimelineKind kind, string action, string target, string detail) => new(
        Now.AddMinutes(-minutes), kind, 4001, Key(4001).CreatedUtc, LongPath, L(action), L(target), L(detail), null, null, null);

    public static PipeResponse Answer(PipeRequest request) => request switch
    {
        StatusRequest => Status(),
        AlertsRequest => new AlertsResponse("1", Alerts(), false),
        AlertDetailsRequest alert => Details(alert.Id),
        AcknowledgeRequest => new AcknowledgeResponse(true),
        ProcessesRequest => Processes(),
        ProcessDetailsRequest process => ProcessDetails(process.Process),
        TimelineRequest => Timeline(),
        _ => new ErrorResponse(PipeError.Internal),
    };
}
