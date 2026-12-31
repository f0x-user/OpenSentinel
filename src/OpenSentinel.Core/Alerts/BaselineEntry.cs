namespace OpenSentinel.Core.Alerts;

public enum BaselineKind
{
    Start,
    Program,
    Destination,
}

/// <summary>
/// Schon Gesehenes: der erste Start, ein Programm (Pfad und Hash) oder ein Ziel eines Programms (Pfad und Host).
/// </summary>
public sealed record BaselineEntry(BaselineKind Kind, string Program, string Target, DateTime FirstUtc, DateTime LastUtc);
