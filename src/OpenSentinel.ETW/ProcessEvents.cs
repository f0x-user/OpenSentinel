namespace OpenSentinel.ETW;

/// <summary>Aus ETW gelesenes Prozessereignis; <see cref="TimestampUtc"/> ist der Zeitstempel des Ereignisses.</summary>
public abstract record ProcessEvent(DateTime TimestampUtc);

/// <summary>Start eines Prozesses oder Eintrag aus dem Bestand (<see cref="IsRundown"/>).</summary>
public sealed record ProcessStarted(
    DateTime TimestampUtc,
    int ProcessId,
    ulong? SequenceNumber,
    DateTime CreatedUtc,
    int ParentProcessId,
    ulong? ParentSequenceNumber,
    int SessionId,
    bool? IsElevated,
    string ImagePath,
    bool IsRundown) : ProcessEvent(TimestampUtc);

public sealed record ProcessStopped(
    DateTime TimestampUtc,
    int ProcessId,
    ulong? SequenceNumber,
    DateTime CreatedUtc,
    DateTime ExitedUtc,
    int ExitCode) : ProcessEvent(TimestampUtc);

/// <summary>Kommandozeile aus der Systemsitzung, noch ungeschwärzt.</summary>
public sealed record CommandLineObserved(
    DateTime TimestampUtc,
    int ProcessId,
    string CommandLine,
    bool IsRundown) : ProcessEvent(TimestampUtc);
