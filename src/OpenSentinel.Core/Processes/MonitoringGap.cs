namespace OpenSentinel.Core.Processes;

public enum GapKind
{
    SessionEnded,
    EventsLost,
    EventsDropped,
    ReadError,
    CommandLinesUnavailable,
    InventoryUnavailable,
    StateEvicted,
    UntrustedEvents,

    /// <summary>Die Verhaltensanalyse ist ausgefallen; die Überwachung selbst lief weiter.</summary>
    AnalysisFailed,
}

/// <summary>Welche Überwachung von einer Lücke betroffen ist.</summary>
public enum GapSource
{
    Process,
    File,
    Registry,
    Network,
    Packets,
    Modules,
}

/// <summary>Zeitraum oder Zeitpunkt, zu dem Ereignisse fehlen können.</summary>
public sealed record MonitoringGap(
    DateTime TimeUtc, GapKind Kind, long Count, string Text, DateTime? EndUtc = null, GapSource Source = GapSource.Process);
