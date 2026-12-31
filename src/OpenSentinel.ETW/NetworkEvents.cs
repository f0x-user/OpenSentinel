using System.Net;
using OpenSentinel.Core.Activity;

namespace OpenSentinel.ETW;

/// <summary>Ereignis der Netzwerksitzung.</summary>
public abstract record NetworkEvent(DateTime TimestampUtc, int ProcessId);

public enum NetworkOperation
{
    Send,
    Receive,
    Connect,
    Disconnect,
    Accept,
    Reconnect,
}

/// <summary>
/// Ereignis von Microsoft-Windows-Kernel-Network. <see cref="NetworkEvent.ProcessId"/> stammt aus den
/// Nutzdaten, nicht aus dem Ereigniskopf.
/// </summary>
public sealed record NetworkTraffic(
    DateTime TimestampUtc,
    int ProcessId,
    NetworkProtocol Protocol,
    NetworkOperation Operation,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort,
    uint Size)
    : NetworkEvent(TimestampUtc, ProcessId);

/// <summary>
/// Ereignis 3018 oder 3020 von Microsoft-Windows-DNS-Client. <see cref="NetworkEvent.ProcessId"/> ist der
/// Absender laut Ereigniskopf; der anfragende Prozess steht in <see cref="ClientProcessId"/>.
/// </summary>
public sealed record DnsAnswered(
    DateTime TimestampUtc, int ProcessId, int ClientProcessId, string Name, uint Type, uint Status, string Results)
    : NetworkEvent(TimestampUtc, ProcessId);
