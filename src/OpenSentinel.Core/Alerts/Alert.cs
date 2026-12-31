using OpenSentinel.Core.Processes;

namespace OpenSentinel.Core.Alerts;

/// <summary>
/// Ein Eintrag der Zeitleiste einer Warnung. <see cref="Files"/> sind höchstens 20 Beispiele,
/// <see cref="FileCount"/> ist die Anzahl aller gemerkten Dateien.
/// </summary>
public sealed record AlertStep(
    DateTime TimeUtc,
    StatementKind Kind,
    IndicatorKind? Indicator,
    int Points,
    ProcessKey? Process,
    string Program,
    string Text,
    IReadOnlyList<string> Files,
    int FileCount,
    string? Target,
    long? Bytes,
    AttributionQuality Attribution);

/// <summary>
/// Warnung zu einem Vorgang. Eine Warnung mit bekannter <see cref="Id"/> ersetzt den früheren Stand.
/// </summary>
public sealed record Alert(
    Guid Id,
    DateTime CreatedUtc,
    DateTime FirstUtc,
    DateTime LastUtc,
    RiskLevel Level,
    Confidence Confidence,
    int Score,
    string Title,
    ProcessKey Process,
    string Program,
    string Reason,
    IReadOnlyList<AlertStep> Steps,
    IReadOnlyList<string> Caveats,
    int Occurrences);
