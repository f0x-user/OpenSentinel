using System.Text.Json.Serialization;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Core.Messages;

/// <summary>Antwort des Dienstes. Texte darin können von fremden Programmen stammen und sind vor der Anzeige zu bereinigen.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(ErrorResponse), "error")]
[JsonDerivedType(typeof(StatusResponse), "status")]
[JsonDerivedType(typeof(ProcessesResponse), "processes")]
[JsonDerivedType(typeof(ProcessDetailsResponse), "process")]
[JsonDerivedType(typeof(TimelineResponse), "timeline")]
[JsonDerivedType(typeof(AlertsResponse), "alerts")]
[JsonDerivedType(typeof(AlertDetailsResponse), "alert")]
[JsonDerivedType(typeof(AcknowledgeResponse), "acknowledge")]
public abstract record PipeResponse;

public enum PipeError
{
    /// <summary>Der Dienst speichert noch nicht oder kann nicht speichern.</summary>
    NoData,

    /// <summary>Die Abfrage dauerte zu lange; Zeitraum oder Filter eingrenzen.</summary>
    Timeout,

    NotFound,

    /// <summary>Die Antwort wäre zu groß.</summary>
    TooLarge,

    Internal,
}

public sealed record ErrorResponse(PipeError Error) : PipeResponse;

public enum MonitoringState
{
    Starting,
    Running,

    /// <summary>Es wird nicht überwacht: Rechte oder Speicher fehlen.</summary>
    Unavailable,
}

/// <summary>Eine eingeschaltete Überwachung; ausgeschaltete fehlen in der Liste.</summary>
public sealed record SourceStatus(GapSource Source, bool IsRunning);

public sealed record AlertCount(RiskLevel Level, int Open, int Total);

/// <param name="AlertsRevision">Ändert sich, sobald sich eine Warnung ändert.</param>
/// <param name="AllowedPrograms">Anzahl der per Prüfsumme als vertraut eingetragenen Programme.</param>
/// <param name="ReportSignedSystemProfiling">Ausgelesene Computerdaten werden auch bei signierten Programmen gemeldet.</param>
/// <param name="ServicePath">Die EXE des Dienstes; die Oberfläche startet sie für den Export.</param>
public sealed record StatusResponse(
    int ProtocolVersion,
    string ServiceVersion,
    DateTime StartedUtc,
    MonitoringState Monitoring,
    IReadOnlyList<SourceStatus> Sources,
    bool AnalysisEnabled,
    int AllowedPrograms,
    bool ReportSignedSystemProfiling,
    bool PacketCaptureEnabled,
    int RetentionDays,
    long StorageBytes,
    long StorageLimitBytes,
    int RunningProcesses,
    int GapsLastDay,
    IReadOnlyList<AlertCount> Alerts,
    string AlertsRevision,
    string ServicePath) : PipeResponse;

public sealed record ProcessSummary(
    ProcessKey Key,
    ProcessKey? ParentKey,
    string? ImagePath,
    bool? IsElevated,
    SignatureStatus? Signature,
    string? Signer);

public sealed record ProcessesResponse(IReadOnlyList<ProcessSummary> Processes, bool IsTruncated) : PipeResponse;

/// <param name="IsTruncated">Es gibt ältere Einträge, die nicht enthalten sind.</param>
public sealed record ProcessDetailsResponse(
    ProcessInfo Process,
    IReadOnlyList<NetworkConnection> Connections,
    IReadOnlyList<DnsQuery> DnsQueries,
    IReadOnlyList<FileActivity> Files,
    IReadOnlyList<RegistryActivity> Registry,
    bool IsTruncated) : PipeResponse;

public enum TimelineKind
{
    ProcessStart,
    ProcessEnd,
    File,
    Registry,
    Connection,
    Dns,
    Alert,
    Gap,
    Configuration,
}

/// <param name="TimeUtc">Bei Dateien, Registry und DNS der Beginn der Minute, sonst der genaue Zeitpunkt.</param>
/// <param name="Program">Programmpfad; fehlt, wenn kein Prozess zugeordnet ist.</param>
/// <param name="Action">Was geschah.</param>
/// <param name="Attribution">Güte der Prozesszuordnung; fehlt, wo es keine gibt.</param>
public sealed record TimelineEntry(
    DateTime TimeUtc,
    TimelineKind Kind,
    int? ProcessId,
    DateTime? ProcessCreatedUtc,
    string? Program,
    LocalText Action,
    LocalText Target,
    LocalText Detail,
    AttributionQuality? Attribution,
    RiskLevel? Level,
    Guid? AlertId);

/// <param name="Entries">Neueste zuerst.</param>
/// <param name="IsTruncated">Es gibt ältere Treffer im Zeitraum.</param>
public sealed record TimelineResponse(IReadOnlyList<TimelineEntry> Entries, bool IsTruncated) : PipeResponse;

public sealed record AlertSummary(
    Guid Id,
    DateTime CreatedUtc,
    DateTime LastUtc,
    RiskLevel Level,
    Confidence Confidence,
    LocalText Title,
    int ProcessId,
    string Program,
    LocalText Reason,
    DateTime? AcknowledgedUtc);

/// <param name="Alerts">Neueste zuerst.</param>
public sealed record AlertsResponse(string Revision, IReadOnlyList<AlertSummary> Alerts, bool IsTruncated) : PipeResponse;

public sealed record AlertDetailsResponse(Alert Alert, DateTime? AcknowledgedUtc) : PipeResponse;

/// <param name="IsAcknowledged">Falsch, wenn die Stufe inzwischen höher ist als die gesehene.</param>
public sealed record AcknowledgeResponse(bool IsAcknowledged) : PipeResponse;
