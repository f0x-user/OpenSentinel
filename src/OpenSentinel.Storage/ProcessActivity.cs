using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Storage;

/// <summary>Alle Aktivitäten eines Prozesses in einem Zeitraum.</summary>
public sealed record ProcessActivity(
    IReadOnlyList<FileActivity> Files,
    IReadOnlyList<RegistryActivity> Registry,
    IReadOnlyList<NetworkConnection> Connections,
    IReadOnlyList<DnsQuery> DnsQueries);

/// <summary>Ein Eintrag samt Güte seiner Zuordnung zum Prozess.</summary>
public sealed record Attributed<T>(T Item, AttributionQuality Attribution);
