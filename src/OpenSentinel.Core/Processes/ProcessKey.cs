namespace OpenSentinel.Core.Processes;

/// <summary>
/// Eindeutiger Schlüssel eines Prozesses. Die PID wird schnell wiederverwendet, erst zusammen mit der
/// Erstellungszeit (100-ns-Schritte, UTC) ist sie eindeutig.
/// </summary>
public readonly record struct ProcessKey(int ProcessId, DateTime CreatedUtc);
