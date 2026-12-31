namespace OpenSentinel.Network;

/// <summary>Eine gewertete DNS-Antwort an den Prozess <see cref="ProcessId"/>.</summary>
public sealed record DnsRecord(int ProcessId, DateTime TimeUtc, string Name, uint Type, uint Status, string Results);
