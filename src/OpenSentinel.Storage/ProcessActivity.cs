using OpenSentinel.Core.Activity;

namespace OpenSentinel.Storage;

/// <summary>Alle Aktivitäten eines Prozesses in einem Zeitraum.</summary>
public sealed record ProcessActivity(
    IReadOnlyList<FileActivity> Files,
    IReadOnlyList<RegistryActivity> Registry,
    IReadOnlyList<NetworkConnection> Connections,
    IReadOnlyList<DnsQuery> DnsQueries);
