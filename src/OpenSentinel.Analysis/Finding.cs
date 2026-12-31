using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>Ein in einem Vorgang erkanntes Merkmal in seiner stärksten Ausprägung.</summary>
internal sealed record Finding(
    IndicatorKind Indicator,
    ProcessBehavior Process,
    DateTime TimeUtc,
    DateTime LastUtc,
    string Text)
{
    public StatementKind Kind { get; init; } = StatementKind.Observation;

    public IReadOnlyList<string> Files { get; init; } = [];

    public int FileCount { get; init; }

    public string? Target { get; init; }

    public long? Bytes { get; init; }

    public AttributionQuality Attribution { get; init; } = AttributionQuality.Exact;

    /// <summary>Ob sich die zeitliche Reihenfolge nicht sicher bestimmen lässt.</summary>
    public bool Ambiguous { get; init; }

    /// <summary>Wenig gesendet, und nur von Programmen mit bekannter Telemetrie, die nichts von den Daten gelesen haben.</summary>
    public bool LikelyTelemetry { get; init; }

    public const int MaxFiles = 20;

    /// <summary>Beispiele für die Zeitleiste, in fester Reihenfolge.</summary>
    public static IReadOnlyList<string> Examples(IEnumerable<string> paths) =>
        [.. paths.Order(StringComparer.OrdinalIgnoreCase).Take(MaxFiles)];
}
