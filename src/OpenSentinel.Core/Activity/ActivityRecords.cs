using OpenSentinel.Core.Processes;

namespace OpenSentinel.Core.Activity;

/// <summary>Kategorie einer Datei. Bei mehreren Treffern gilt die mit dem höheren Wert.</summary>
public enum FileCategory
{
    Other,
    UserDirectory,
    Configuration,
    Archive,
    Image,
    Document,
    Pdf,
    KnowledgeBase,
    BrowserProfile,
    Credential,
}

public enum RegistryCategory
{
    Other,
    Autostart,
    Service,
    ScheduledTask,
    Defender,
    Firewall,
    SecurityPolicy,
}

/// <summary>Zähler von Dateizugriffen. Nur erfolgreiche Vorgänge zählen, außer den drei Fehlerzählern.</summary>
public readonly record struct FileCounters
{
    public long Opens { get; init; }

    public long Reads { get; init; }

    public long BytesRead { get; init; }

    public long Writes { get; init; }

    public long BytesWritten { get; init; }

    public long Creates { get; init; }

    public long Overwrites { get; init; }

    public long AttributeChanges { get; init; }

    public long Deletes { get; init; }

    public long Renames { get; init; }

    public long Denied { get; init; }

    public long Failed { get; init; }

    public long NotFound { get; init; }

    public static FileCounters operator +(FileCounters left, FileCounters right) => Add(left, right);

    public static FileCounters Add(FileCounters left, FileCounters right) => new()
    {
        Opens = left.Opens + right.Opens,
        Reads = left.Reads + right.Reads,
        BytesRead = left.BytesRead + right.BytesRead,
        Writes = left.Writes + right.Writes,
        BytesWritten = left.BytesWritten + right.BytesWritten,
        Creates = left.Creates + right.Creates,
        Overwrites = left.Overwrites + right.Overwrites,
        AttributeChanges = left.AttributeChanges + right.AttributeChanges,
        Deletes = left.Deletes + right.Deletes,
        Renames = left.Renames + right.Renames,
        Denied = left.Denied + right.Denied,
        Failed = left.Failed + right.Failed,
        NotFound = left.NotFound + right.NotFound,
    };
}

/// <summary>Zähler von Registry-Zugriffen.</summary>
public readonly record struct RegistryCounters
{
    public long Opens { get; init; }

    public long Creates { get; init; }

    public long Deletes { get; init; }

    public long SetValues { get; init; }

    public long DeleteValues { get; init; }

    public long ReadValues { get; init; }

    public long Denied { get; init; }

    public long Failed { get; init; }

    public long NotFound { get; init; }

    public static RegistryCounters operator +(RegistryCounters left, RegistryCounters right) => Add(left, right);

    public static RegistryCounters Add(RegistryCounters left, RegistryCounters right) => new()
    {
        Opens = left.Opens + right.Opens,
        Creates = left.Creates + right.Creates,
        Deletes = left.Deletes + right.Deletes,
        SetValues = left.SetValues + right.SetValues,
        DeleteValues = left.DeleteValues + right.DeleteValues,
        ReadValues = left.ReadValues + right.ReadValues,
        Denied = left.Denied + right.Denied,
        Failed = left.Failed + right.Failed,
        NotFound = left.NotFound + right.NotFound,
    };
}

/// <summary>
/// Wonach eine gespeicherte Zeile zusammengefasst ist. <see cref="ProcessCreatedUtc"/> fehlt, wenn zur
/// PID kein Prozess bekannt ist. Sammelzeilen (<see cref="IsSummary"/>) haben leere Pfade.
/// </summary>
public sealed record ActivityKey(
    int ProcessId,
    DateTime? ProcessCreatedUtc,
    DateTime MinuteUtc,
    string Path,
    string NewPath,
    string ValueName,
    AttributionQuality Attribution,
    bool IsSummary);

public sealed record FileActivity(ActivityKey Key, FileCategory Category, FileCounters Counters);

public sealed record RegistryActivity(ActivityKey Key, RegistryCategory Category, RegistryCounters Counters);
