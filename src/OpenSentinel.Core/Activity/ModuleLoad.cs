namespace OpenSentinel.Core.Activity;

/// <summary>Ein in einen Prozess geladenes Modul.</summary>
public sealed record ModuleLoad(int ProcessId, DateTime TimeUtc, string Path);
