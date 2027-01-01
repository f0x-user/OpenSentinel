namespace OpenSentinel.Core.Alerts;

/// <summary>Die Werte werden gespeichert und dürfen sich nicht ändern.</summary>
public enum BaselineKind
{
    Start,
    Program,
    Destination,

    // Gemerkte Merkmale je Programmkennung (Vergleich vor und nach einem Update).

    /// <summary>Das Programm selbst: bekannt seit und zuletzt.</summary>
    KnownProgram,

    /// <summary>Hash der Programmdatei.</summary>
    ProgramFile,

    /// <summary>Ein Update an einem Kalendertag (UTC).</summary>
    ProgramUpdate,

    /// <summary>Art gelesener Computerdaten.</summary>
    ProgramSystemData,

    /// <summary>Ziel im Internet, verkürzt.</summary>
    ProgramDestination,

    /// <summary>Zugriff auf Zugangsdaten, die dem Programm nicht gehören.</summary>
    ProgramCredentials,

    /// <summary>Viele persönliche Dateien gelesen.</summary>
    ProgramPersonalFiles,
}

/// <summary>
/// Schon Gesehenes: der erste Start, ein Programm (Pfad und Hash), ein Ziel eines Programms (Pfad und Host) oder
/// ein Merkmal eines Programms (Programmkennung und Merkmal).
/// </summary>
public sealed record BaselineEntry(BaselineKind Kind, string Program, string Target, DateTime FirstUtc, DateTime LastUtc);
