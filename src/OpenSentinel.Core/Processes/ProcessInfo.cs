namespace OpenSentinel.Core.Processes;

/// <summary>Wie sicher eine Zuordnung ist.</summary>
public enum AttributionQuality
{
    Unknown,
    Inferred,
    Exact,
}

/// <summary>Bekannter Stand eines Prozesses. Fehlende Angaben sind <see langword="null"/>.</summary>
public sealed record ProcessInfo
{
    public required ProcessKey Key { get; init; }

    public ulong? SequenceNumber { get; init; }

    public ProcessKey? ParentKey { get; init; }

    public int? ParentProcessId { get; init; }

    public AttributionQuality ParentAttribution { get; init; }

    public int? SessionId { get; init; }

    public bool? IsElevated { get; init; }

    public string? ImagePath { get; init; }

    /// <summary>Immer bereits geschwärzt.</summary>
    public string? CommandLine { get; init; }

    public DateTime? EndedUtc { get; init; }

    public int? ExitCode { get; init; }

    public FileInspection? Inspection { get; init; }
}
