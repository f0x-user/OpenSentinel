using System.Net;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;

namespace OpenSentinel.Network;

/// <summary>
/// Führt die Netzwerkereignisse zu Verbindungen zusammen und wertet die DNS-Antworten aus. Ausgegeben werden
/// Stände mit absoluten Summen, noch ohne Prozesszuordnung: bei Änderung spätestens nach <see cref="MaxHold"/>,
/// am Ende sofort. Ohne Uhrzugriff und nicht threadsicher.
/// </summary>
public sealed class ConnectionCorrelator(
    Action<NetworkConnection> emitConnection,
    Action<DnsRecord> emitDns,
    Func<int, bool> isDnsService,
    int maxConnections = 50_000,
    int maxHosts = 100_000)
{
    public static readonly TimeSpan MaxHold = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan UdpIdle = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan HostNameLifetime = TimeSpan.FromHours(1);
    public const int MaxNameLength = 255;
    public const int MaxResultsLength = 1024;

    private const uint NotInCache = 9701;
    private const uint TimedOut = 1460;
    private const uint Cancelled = 1223;
    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(1);

    private readonly BoundedMap<ConnectionKey, Connection> _connections = new(maxConnections);
    private readonly BoundedMap<(int ProcessId, IPAddress Address), (string Name, DateTime TimeUtc)> _hosts = new(maxHosts);
    private readonly HashSet<Connection> _udp = [];
    private readonly Queue<(Connection Connection, int Version, DateTime SinceUtc)> _due = new();
    private DateTime _nextSweep;

    /// <summary>Anzahl der wegen voller Tabellen verdrängten Einträge.</summary>
    public long Evicted { get; private set; }

    /// <summary>Anzahl der verworfenen DNS-Ereignisse, die nicht vom DNS-Dienst stammen.</summary>
    public long Untrusted { get; private set; }

    public void Handle(NetworkEvent networkEvent)
    {
        ArgumentNullException.ThrowIfNull(networkEvent);
        Tick(networkEvent.TimestampUtc);
        switch (networkEvent)
        {
            case NetworkTraffic traffic:
                Traffic(traffic);
                break;
            case DnsAnswered answer:
                Answered(answer);
                break;
        }
    }

    /// <summary>Gibt fällige Zwischenstände aus und schließt UDP-Verbindungen ohne Verkehr ab.</summary>
    public void Tick(DateTime nowUtc)
    {
        while (_due.TryPeek(out var next) && (!IsPending(next.Connection, next.Version) || nowUtc - next.SinceUtc >= MaxHold))
        {
            _due.Dequeue();
            if (IsPending(next.Connection, next.Version))
            {
                Emit(next.Connection);
            }
        }

        if (nowUtc >= _nextSweep)
        {
            _nextSweep = nowUtc + SweepInterval;
            foreach (var idle in _udp.Where(connection => nowUtc - connection.LastUtc >= UdpIdle).ToArray())
            {
                Close(idle, idle.LastUtc);
            }
        }
    }

    /// <summary>Gibt alle geänderten Stände aus; die Verbindungen bleiben offen.</summary>
    public void Flush()
    {
        while (_due.TryDequeue(out var next))
        {
            if (IsPending(next.Connection, next.Version))
            {
                Emit(next.Connection);
            }
        }
    }

    private static bool IsPending(Connection connection, int version) => connection.Dirty && connection.Version == version;

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static string Truncate(string text, int length) => text.Length <= length ? text : text[..length];

    private void Traffic(NetworkTraffic traffic)
    {
        var key = new ConnectionKey(
            traffic.ProcessId, traffic.Protocol, traffic.LocalAddress, traffic.LocalPort, traffic.RemoteAddress, traffic.RemotePort);
        var time = traffic.TimestampUtc;
        _connections.TryGetValue(key, out var connection);
        // Der regelmäßige Durchlauf kann noch ausstehen.
        if (connection is not null && key.Protocol == NetworkProtocol.Udp && time - connection.LastUtc >= UdpIdle)
        {
            Close(connection, connection.LastUtc);
            connection = null;
        }

        switch (traffic.Operation)
        {
            case NetworkOperation.Connect or NetworkOperation.Accept:
                // Nach vergeblichen Versuchen doch verbunden: Das bleibt dieselbe Verbindung.
                if (connection is { IsAttempt: true })
                {
                    connection.IsAttempt = false;
                }
                else
                {
                    if (connection is not null)
                    {
                        Close(connection, connection.LastUtc);
                    }

                    connection = Open(key, time);
                }

                connection.StartedUtc = time;
                connection.Direction = traffic.Operation == NetworkOperation.Connect
                    ? ConnectionDirection.Outbound
                    : ConnectionDirection.Inbound;
                Changed(connection, time);
                break;
            case NetworkOperation.Reconnect:
                if (connection is null)
                {
                    connection = Open(key, time);
                    connection.Direction = ConnectionDirection.Outbound;
                    connection.IsAttempt = true;
                    Changed(connection, time);
                }
                else if (connection.IsAttempt)
                {
                    Changed(connection, time);
                }

                break;
            case NetworkOperation.Send or NetworkOperation.Receive:
                connection ??= Open(key, time);
                connection.IsAttempt = false;
                if (traffic.Operation == NetworkOperation.Send)
                {
                    connection.BytesSent += traffic.Size;
                    connection.SendCount++;
                }
                else
                {
                    connection.BytesReceived += traffic.Size;
                    connection.ReceiveCount++;
                }

                Changed(connection, time);
                break;
            case NetworkOperation.Disconnect:
                if (connection is not null)
                {
                    connection.Failed = connection.IsAttempt;
                    if (time > connection.LastUtc)
                    {
                        connection.LastUtc = time;
                    }

                    Close(connection, time);
                }

                break;
        }
    }

    private Connection Open(ConnectionKey key, DateTime time)
    {
        var connection = new Connection(key, time);
        var address = Normalize(key.RemoteAddress);
        if (_hosts.TryGetValue((key.ProcessId, address), out var host) && time - host.TimeUtc <= HostNameLifetime)
        {
            connection.HostName = host.Name;
            connection.HostNameUtc = host.TimeUtc;
        }

        if (_connections.Set(key, connection, out var evicted))
        {
            Evicted++;
            _udp.Remove(evicted);
            if (evicted.Dirty)
            {
                Emit(evicted);
            }
        }

        if (key.Protocol == NetworkProtocol.Udp)
        {
            _udp.Add(connection);
        }

        return connection;
    }

    private void Changed(Connection connection, DateTime time)
    {
        if (time > connection.LastUtc)
        {
            connection.LastUtc = time;
        }

        if (!connection.Dirty)
        {
            connection.Dirty = true;
            _due.Enqueue((connection, connection.Version, time));
        }
    }

    private void Close(Connection connection, DateTime endedUtc)
    {
        connection.EndedUtc = endedUtc;
        _connections.Remove(connection.Key, out _);
        _udp.Remove(connection);
        Emit(connection);
    }

    private void Emit(Connection connection)
    {
        connection.Dirty = false;
        connection.Version++;
        var key = connection.Key;
        emitConnection(new NetworkConnection(
            key.ProcessId,
            null,
            connection.FirstUtc,
            key.Protocol,
            key.LocalAddress.ToString(),
            key.LocalPort,
            key.RemoteAddress.ToString(),
            key.RemotePort,
            AttributionQuality.Exact,
            connection.Direction,
            connection.StartedUtc,
            connection.LastUtc,
            connection.EndedUtc,
            connection.Failed,
            connection.BytesSent,
            connection.BytesReceived,
            connection.SendCount,
            connection.ReceiveCount,
            connection.HostName)
        { HostNameUtc = connection.HostNameUtc });
    }

    private void Answered(DnsAnswered answer)
    {
        // Jeder Benutzer kann den Provider fälschen; der Absender im Ereigniskopf aber nicht.
        if (!isDnsService(answer.ProcessId))
        {
            Untrusted++;
            return;
        }

        // Zwischenschritte: nicht im Cache, Netz ohne Antwort, anderes Netz war schneller.
        if (answer.Status is NotInCache or TimedOut or Cancelled)
        {
            return;
        }

        var name = Truncate(answer.Name.TrimEnd('.').ToLowerInvariant(), MaxNameLength);
        if (answer.Status == 0)
        {
            foreach (var entry in answer.Results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                // Ohne Punkt oder Doppelpunkt läse TryParse auch eine bloße Zahl als Adresse.
                if (entry.AsSpan().IndexOfAny('.', ':') >= 0 && IPAddress.TryParse(entry, out var address))
                {
                    Remember(answer.ClientProcessId, Normalize(address), name, answer.TimestampUtc);
                }
            }
        }

        emitDns(new DnsRecord(
            answer.ClientProcessId, answer.TimestampUtc, name, answer.Type, answer.Status, Truncate(answer.Results, MaxResultsLength)));
    }

    private void Remember(int processId, IPAddress address, string name, DateTime time)
    {
        if (_hosts.TryGetValue((processId, address), out var known) && known.TimeUtc > time)
        {
            return;
        }

        if (_hosts.Set((processId, address), (name, time), out _))
        {
            Evicted++;
        }
    }

    private readonly record struct ConnectionKey(
        int ProcessId, NetworkProtocol Protocol, IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort);

    private sealed class Connection(ConnectionKey key, DateTime firstUtc)
    {
        public ConnectionKey Key { get; } = key;

        public DateTime FirstUtc { get; } = firstUtc;

        public DateTime LastUtc { get; set; } = firstUtc;

        public ConnectionDirection Direction { get; set; }

        public DateTime? StartedUtc { get; set; }

        public DateTime? EndedUtc { get; set; }

        /// <summary>Bisher nur erneute Verbindungsversuche gesehen.</summary>
        public bool IsAttempt { get; set; }

        public bool Failed { get; set; }

        public long BytesSent { get; set; }

        public long BytesReceived { get; set; }

        public long SendCount { get; set; }

        public long ReceiveCount { get; set; }

        public string? HostName { get; set; }

        public DateTime? HostNameUtc { get; set; }

        /// <summary>Seit der letzten Ausgabe geändert.</summary>
        public bool Dirty { get; set; }

        /// <summary>Zählt die Ausgaben; macht ältere Einträge der Warteschlange ungültig.</summary>
        public int Version { get; set; }
    }
}
