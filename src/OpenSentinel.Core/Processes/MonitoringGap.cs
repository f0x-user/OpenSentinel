using OpenSentinel.Core.Text;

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

    /// <summary>Ältere Daten stehen wegen der Größengrenze nur noch im Archiv.</summary>
    DataArchived,

    /// <summary>Ältere Daten wurden wegen einer Obergrenze gelöscht.</summary>
    DataDeleted,

    /// <summary>Der Speicher war nicht benutzbar; in dieser Zeit wurde nicht überwacht oder Daten gingen verloren.</summary>
    StorageUnavailable,

    /// <summary>Die Datenbank war beschädigt und wurde durch eine neue ersetzt.</summary>
    DatabaseReplaced,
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
    Wmi,
}

/// <summary>Zeitraum oder Zeitpunkt, zu dem Ereignisse fehlen können.</summary>
public sealed record MonitoringGap(
    DateTime TimeUtc, GapKind Kind, long Count, LocalText Text, DateTime? EndUtc = null, GapSource Source = GapSource.Process);
