namespace OpenSentinel.Core.Processes;

public enum GapKind
{
    SessionEnded,
    EventsLost,
    EventsDropped,
    ReadError,
    CommandLinesUnavailable,
}

/// <summary>Zeitraum oder Zeitpunkt, zu dem Ereignisse fehlen können.</summary>
public sealed record MonitoringGap(DateTime TimeUtc, GapKind Kind, long Count, string Text, DateTime? EndUtc = null);
