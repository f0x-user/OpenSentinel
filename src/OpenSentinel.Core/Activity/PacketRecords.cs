namespace OpenSentinel.Core.Activity;

/// <summary>Die Werte sind die Bits im TCP-Kopf.</summary>
[Flags]
public enum TcpControl
{
    None = 0,
    Fin = 1,
    Syn = 2,
    Rst = 4,
    Psh = 8,
    Ack = 16,
    Urg = 32,
}

/// <summary>
/// Kopfdaten eines mitgeschnittenen Pakets, ohne Nutzdaten. <see cref="Protocol"/> ist die IP-Protokollnummer,
/// <see cref="Length"/> die Länge auf der Leitung. Ist die Richtung unbekannt, ist „lokal“ die Quelle.
/// <see cref="Info"/> nennt bei DNS die erste Frage und bei TLS den Servernamen, sonst ist es leer.
/// Pakete tragen keine PID; eine Zuordnung zu Prozessen entsteht erst beim Lesen und ist abgeleitet.
/// </summary>
public sealed record PacketRecord(
    DateTime TimeUtc,
    ConnectionDirection Direction,
    int Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    int Length,
    TcpControl Flags,
    string Info);

/// <summary>
/// Alle Pakete einer Minute zwischen zwei Endpunkten. Pakete unbekannter Richtung zählen als gesendet.
/// Servername, ALPN und TLS-Version (höchste angebotene, etwa 0x0304) stammen aus dem ClientHello.
/// </summary>
public sealed record PacketFlow(
    DateTime MinuteUtc,
    int Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    long PacketsSent,
    long PacketsReceived,
    long BytesSent,
    long BytesReceived,
    long SynCount,
    long FinCount,
    long RstCount,
    string? ServerName,
    string? Alpn,
    int? TlsVersion);
