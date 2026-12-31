using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.FileSystem;

/// <summary>
/// Zugriffe eines Prozesses über ein Dateiobjekt in einem Zeitraum. Pfade sind Gerätepfade; ein leerer Pfad
/// bedeutet unbekannt. <see cref="NewPath"/> ist nur nach gelungenem Umbenennen gesetzt.
/// </summary>
public sealed record FileAccessRecord(
    int ProcessId,
    DateTime FirstUtc,
    DateTime LastUtc,
    string Path,
    string NewPath,
    FileCounters Counters,
    AttributionQuality Attribution);
