using OpenSentinel.Core.Processes;

namespace OpenSentinel.Core.Activity;

/// <summary>Die Werte sind die IP-Protokollnummern.</summary>
public enum NetworkProtocol
{
    Tcp = 6,
    Udp = 17,
}

public enum ConnectionDirection
{
    Unknown,
    Outbound,
    Inbound,
}

/// <summary>
/// Stand einer Verbindung mit absoluten Summen. Zusammen mit PID, Erstellungszeit, Protokoll und den beiden
/// Endpunkten kennzeichnet <see cref="FirstUtc"/> die Verbindung; ein späterer Stand ersetzt den früheren.
/// <see cref="StartedUtc"/> fehlt, wenn der Aufbau nicht gesehen wurde. <see cref="HostName"/> ist aus den
/// DNS-Antworten an denselben Prozess abgeleitet; mehrere Namen können dieselbe Adresse haben.
/// </summary>
public sealed record NetworkConnection(
    int ProcessId,
    DateTime? ProcessCreatedUtc,
    DateTime FirstUtc,
    NetworkProtocol Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    AttributionQuality Attribution,
    ConnectionDirection Direction,
    DateTime? StartedUtc,
    DateTime LastUtc,
    DateTime? EndedUtc,
    bool Failed,
    long BytesSent,
    long BytesReceived,
    long SendCount,
    long ReceiveCount,
    string? HostName)
{
    /// <summary>Zeit der DNS-Antwort zu <see cref="HostName"/>; wird nicht gespeichert.</summary>
    public DateTime? HostNameUtc { get; init; }
}

/// <summary>
/// Gleiche DNS-Anfragen eines Prozesses in einer Minute. <see cref="Results"/> ist die Antwort der letzten.
/// </summary>
public sealed record DnsQuery(
    int ProcessId,
    DateTime? ProcessCreatedUtc,
    DateTime MinuteUtc,
    string Name,
    uint Type,
    uint Status,
    AttributionQuality Attribution,
    string Results,
    long Count);
