namespace OpenSentinel.ETW;

/// <summary>Ereignis von Microsoft-Windows-Kernel-File. <see cref="ProcessId"/> stammt aus dem Ereigniskopf.</summary>
public abstract record FileEvent(DateTime TimestampUtc, int ProcessId);

/// <summary>Ereignisse 10 und 11: Name zu einem FileKey bekannt oder ungültig.</summary>
public sealed record FileNamed(DateTime TimestampUtc, int ProcessId, ulong FileKey, string Name, bool IsRemoved)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignis 12.</summary>
public sealed record FileCreateRequested(
    DateTime TimestampUtc, int ProcessId, ulong Irp, ulong FileObject, uint CreateOptions, string Name)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignis 13: Das letzte Handle ist geschlossen.</summary>
public sealed record FileCleanedUp(DateTime TimestampUtc, int ProcessId, ulong FileObject, ulong FileKey)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignis 14: Das Objekt wird freigegeben, wegen des Caches oft erst Sekunden nach dem letzten Handle.</summary>
public sealed record FileClosed(DateTime TimestampUtc, int ProcessId, ulong FileObject, ulong FileKey)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignisse 15 und 16.</summary>
public sealed record FileTransferRequested(
    DateTime TimestampUtc, int ProcessId, bool IsWrite, ulong Irp, ulong FileObject, ulong FileKey, uint IoFlags)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignis 17.</summary>
public sealed record FileInformationRequested(
    DateTime TimestampUtc, int ProcessId, ulong Irp, ulong FileObject, ulong FileKey, uint InfoClass)
    : FileEvent(TimestampUtc, ProcessId);

public enum FilePathOperation
{
    Delete,
    Rename,
    Link,
}

/// <summary>Ereignisse 26 bis 28. Beim Umbenennen ist <see cref="FilePath"/> der neue Pfad.</summary>
public sealed record FilePathRequested(
    DateTime TimestampUtc, int ProcessId, FilePathOperation Operation, ulong Irp, ulong FileObject, ulong FileKey, string FilePath)
    : FileEvent(TimestampUtc, ProcessId);

/// <summary>Ereignis 24: Ergebnis der Operation mit gleichem Irp.</summary>
public sealed record FileOperationEnded(DateTime TimestampUtc, int ProcessId, ulong Irp, ulong Information, uint Status)
    : FileEvent(TimestampUtc, ProcessId);
