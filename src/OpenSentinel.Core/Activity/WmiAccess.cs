namespace OpenSentinel.Core.Activity;

/// <summary>
/// Eine lokale WMI-Abfrage nach Computerdaten. Nur die abgefragte Klasse; Abfragetext und Benutzername werden
/// nicht weitergegeben.
/// </summary>
public sealed record WmiAccess(int ProcessId, DateTime ProcessCreatedUtc, DateTime TimeUtc, string ClassName);
