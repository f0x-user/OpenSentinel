using System.Net;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Network;

namespace OpenSentinel.UnitTests;

public class ConnectionCorrelatorTests
{
    private const int Service = 900, Client = 10, Other = 11;
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.10");
    private static readonly IPAddress Remote = IPAddress.Parse("104.20.23.154");
    private static readonly DateTime T0 = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly List<NetworkConnection> _connections = [];
    private readonly List<DnsRecord> _dns = [];
    private readonly ConnectionCorrelator _correlator;

    public ConnectionCorrelatorTests() => _correlator = Create();

    [Fact]
    public void Connect_traffic_and_disconnect_yield_one_record()
    {
        Tcp(0, NetworkOperation.Connect);
        Tcp(1, NetworkOperation.Send, 100);
        Tcp(2, NetworkOperation.Send, 23);
        Tcp(3, NetworkOperation.Receive, 500);
        Tcp(4, NetworkOperation.Disconnect);

        Assert.Equal(
            new NetworkConnection(
                Client, null, At(0), NetworkProtocol.Tcp, "192.168.1.10", 50_000, "104.20.23.154", 443, AttributionQuality.Exact,
                ConnectionDirection.Outbound, At(0), At(4), At(4), false, 123, 500, 2, 1, null),
            Assert.Single(_connections));
    }

    [Fact]
    public void Accept_starts_an_inbound_connection()
    {
        Tcp(0, NetworkOperation.Accept);
        Tcp(1, NetworkOperation.Disconnect);

        var record = Assert.Single(_connections);
        Assert.Equal((ConnectionDirection.Inbound, (DateTime?)At(0)), (record.Direction, record.StartedUtc));
    }

    [Fact]
    public void Connection_open_before_the_start_has_unknown_start_and_direction()
    {
        Tcp(0, NetworkOperation.Receive, 7);
        Tcp(1, NetworkOperation.Disconnect);

        var record = Assert.Single(_connections);
        Assert.Equal((ConnectionDirection.Unknown, (DateTime?)null, (DateTime?)At(1), false), (record.Direction, record.StartedUtc, record.EndedUtc, record.Failed));
    }

    [Fact]
    public void Repeated_or_unknown_disconnect_yields_nothing_more()
    {
        Tcp(0, NetworkOperation.Disconnect);
        Tcp(1, NetworkOperation.Connect);
        Tcp(2, NetworkOperation.Disconnect);
        Tcp(3, NetworkOperation.Disconnect);
        _correlator.Flush();

        Assert.Single(_connections);
    }

    [Fact]
    public void Refused_attempt_is_reported_as_failed()
    {
        Tcp(0, NetworkOperation.Reconnect);
        Tcp(1, NetworkOperation.Reconnect);
        Tcp(2, NetworkOperation.Disconnect);

        var record = Assert.Single(_connections);
        Assert.True(record.Failed);
        Assert.Equal((ConnectionDirection.Outbound, (DateTime?)null, (DateTime?)At(2)), (record.Direction, record.StartedUtc, record.EndedUtc));
        Assert.Equal((At(0), At(2)), (record.FirstUtc, record.LastUtc));
    }

    [Fact]
    public void Connection_after_retries_stays_one_connection()
    {
        Tcp(0, NetworkOperation.Reconnect);
        Tcp(1, NetworkOperation.Connect);
        Tcp(2, NetworkOperation.Disconnect);

        var connection = Assert.Single(_connections);
        Assert.Equal((At(0), (DateTime?)At(1), false), (connection.FirstUtc, connection.StartedUtc, connection.Failed));
    }

    [Fact]
    public void Reconnect_on_an_established_connection_has_no_effect()
    {
        Tcp(0, NetworkOperation.Connect);
        Tcp(1, NetworkOperation.Reconnect);
        Tcp(2, NetworkOperation.Disconnect);

        var record = Assert.Single(_connections);
        Assert.False(record.Failed);
        Assert.Equal(At(0), record.StartedUtc);
    }

    [Fact]
    public void Reused_key_is_a_new_record()
    {
        Tcp(0, NetworkOperation.Connect);
        Tcp(1, NetworkOperation.Send, 5);
        // Das Ende der ersten Verbindung ging verloren.
        Tcp(2, NetworkOperation.Connect);
        Tcp(3, NetworkOperation.Send, 9);
        Tcp(4, NetworkOperation.Disconnect);
        Tcp(5, NetworkOperation.Accept);
        _correlator.Flush();

        Assert.Equal([At(0), At(2), At(5)], _connections.Select(record => record.FirstUtc));
        Assert.Equal([5L, 9L, 0L], _connections.Select(record => record.BytesSent));
        Assert.Equal([At(1), At(4), null], _connections.Select(record => record.EndedUtc));
    }

    [Fact]
    public void Changes_are_emitted_after_ten_seconds_with_absolute_totals()
    {
        Tcp(0, NetworkOperation.Connect);
        Tcp(1, NetworkOperation.Send, 100);
        _correlator.Tick(At(9.9));
        Assert.Empty(_connections);

        _correlator.Tick(At(10));
        Assert.Equal((100L, (DateTime?)null), (Assert.Single(_connections).BytesSent, _connections[0].EndedUtc));

        // Unverändert: nichts Neues.
        _correlator.Tick(At(30));
        _correlator.Flush();
        Assert.Single(_connections);

        Tcp(31, NetworkOperation.Send, 50);
        _correlator.Tick(At(40.9));
        Assert.Single(_connections);
        _correlator.Tick(At(41));
        Assert.Equal((150L, 2L, At(0)), (_connections[1].BytesSent, _connections[1].SendCount, _connections[1].FirstUtc));
    }

    [Fact]
    public void Flush_emits_changed_connections_and_keeps_them_open()
    {
        Tcp(0, NetworkOperation.Send, 1);
        _correlator.Flush();
        Tcp(1, NetworkOperation.Send, 1);
        _correlator.Flush();

        Assert.Equal([1L, 2L], _connections.Select(record => record.BytesSent));
        Assert.All(_connections, record => Assert.Null(record.EndedUtc));
    }

    [Fact]
    public void Udp_ends_after_a_minute_without_traffic()
    {
        Udp(0, NetworkOperation.Send, 100);
        Udp(5, NetworkOperation.Receive, 30);
        _correlator.Tick(At(64));
        Assert.Null(Assert.Single(_connections).EndedUtc);

        _correlator.Tick(At(65));
        Assert.Equal(2, _connections.Count);
        Assert.Equal(((DateTime?)At(5), 100L, 30L), (_connections[1].EndedUtc, _connections[1].BytesSent, _connections[1].BytesReceived));

        _correlator.Tick(At(200));
        Assert.Equal(2, _connections.Count);
    }

    [Fact]
    public void Udp_traffic_after_the_idle_time_starts_a_new_record_even_between_sweeps()
    {
        Udp(0, NetworkOperation.Send, 1);
        _correlator.Tick(At(59.9));
        Udp(60, NetworkOperation.Send, 2);
        _correlator.Flush();

        Assert.Equal([At(0), At(60)], _connections.Where(record => record.FirstUtc == record.LastUtc).Select(record => record.FirstUtc).Distinct());
        Assert.Equal(2L, _connections[^1].BytesSent);
    }

    [Fact]
    public void Tcp_does_not_end_by_idling()
    {
        Tcp(0, NetworkOperation.Connect);
        _correlator.Tick(At(3600));

        Assert.Null(Assert.Single(_connections).EndedUtc);
    }

    [Fact]
    public void Full_table_evicts_and_emits_the_changed_state()
    {
        var correlator = Create(maxConnections: 1);
        correlator.Handle(Traffic(0, NetworkOperation.Send, 5));
        correlator.Handle(Traffic(1, NetworkOperation.Send, 6, localPort: 50_001));

        Assert.Equal(1, correlator.Evicted);
        var record = Assert.Single(_connections);
        Assert.Equal((5L, (DateTime?)null), (record.BytesSent, record.EndedUtc));
    }

    [Fact]
    public void Host_name_comes_only_from_answers_to_the_same_process()
    {
        Dns(0, Other, "fremd.example", "104.20.23.154;");
        Tcp(1, NetworkOperation.Connect);
        Dns(2, Client, "Alt.Example.", "104.20.23.154;");
        Dns(3, Client, "neu.example", "type:  5 cdn.example;172.66.147.243;::ffff:104.20.23.154;");
        Tcp(4, NetworkOperation.Disconnect);
        Tcp(5, NetworkOperation.Connect);
        Tcp(6, NetworkOperation.Disconnect);

        // Die erste Verbindung begann vor der Antwort und bleibt ohne Namen.
        Assert.Equal([null, "neu.example"], _connections.Select(record => record.HostName));
    }

    [Fact]
    public void Host_name_is_found_for_mapped_addresses_and_expires_after_an_hour()
    {
        Dns(0, Client, "a.example", "104.20.23.154");
        _correlator.Handle(Traffic(1, NetworkOperation.Send, 1, remote: Remote.MapToIPv6()));
        Tcp(3600, NetworkOperation.Connect);
        _correlator.Flush();
        Tcp(3601, NetworkOperation.Connect);
        _correlator.Flush();

        Assert.Equal("a.example", _connections[0].HostName);
        Assert.Equal("a.example", _connections.Single(record => record.FirstUtc == At(3600) && record.EndedUtc is null).HostName);
        Assert.Null(_connections.Single(record => record.FirstUtc == At(3601)).HostName);
    }

    [Fact]
    public void Failed_lookups_give_no_host_name()
    {
        Dns(0, Client, "a.example", "104.20.23.154;", status: 9003);
        Tcp(1, NetworkOperation.Connect);
        _correlator.Flush();

        Assert.Null(Assert.Single(_connections).HostName);
        Assert.Equal(9003u, Assert.Single(_dns).Status);
    }

    [Fact]
    public void Answers_from_other_senders_are_counted_and_dropped()
    {
        _correlator.Handle(new DnsAnswered(At(0), Other, Client, "falsch.example", 1, 0, "104.20.23.154;"));
        Tcp(1, NetworkOperation.Connect);
        _correlator.Flush();

        Assert.Equal(1, _correlator.Untrusted);
        Assert.Empty(_dns);
        Assert.Null(Assert.Single(_connections).HostName);
    }

    [Fact]
    public void Cache_miss_is_ignored()
    {
        Dns(0, Client, "a.example", "", status: 9701);

        Assert.Empty(_dns);
        Assert.Equal(0, _correlator.Untrusted);
    }

    [Theory]
    [InlineData(1460u)]
    [InlineData(1223u)]
    public void Unanswered_and_cancelled_queries_are_recorded_without_a_host_name(uint status)
    {
        Dns(0, Client, "geheim.example", "104.20.23.154;", status: status);
        Tcp(1, NetworkOperation.Connect);
        Tcp(2, NetworkOperation.Disconnect);

        Assert.Equal(("geheim.example", status), (Assert.Single(_dns).Name, _dns[0].Status));
        Assert.Null(Assert.Single(_connections).HostName);
    }

    [Fact]
    public void Names_are_normalized_and_texts_limited()
    {
        Dns(0, Client, "WWW.Example.ORG.", "104.20.23.154;");
        Dns(1, Client, new string('A', 300), new string('x', 2000));

        Assert.Equal(new DnsRecord(Client, At(0), "www.example.org", 1, 0, "104.20.23.154;"), _dns[0]);
        Assert.Equal((new string('a', 255), 1024), (_dns[1].Name, _dns[1].Results.Length));
    }

    private static DateTime At(double seconds) => T0.AddSeconds(seconds);

    private static NetworkTraffic Traffic(
        double seconds,
        NetworkOperation operation,
        uint size = 0,
        NetworkProtocol protocol = NetworkProtocol.Tcp,
        int localPort = 50_000,
        IPAddress? remote = null) =>
        new(At(seconds), Client, protocol, operation, Local, localPort, remote ?? Remote, 443, size);

    private ConnectionCorrelator Create(int maxConnections = 100) =>
        new(_connections.Add, _dns.Add, processId => processId == Service, maxConnections);

    private void Tcp(double seconds, NetworkOperation operation, uint size = 0) =>
        _correlator.Handle(Traffic(seconds, operation, size));

    private void Udp(double seconds, NetworkOperation operation, uint size) =>
        _correlator.Handle(Traffic(seconds, operation, size, NetworkProtocol.Udp));

    private void Dns(double seconds, int client, string name, string results, uint status = 0) =>
        _correlator.Handle(new DnsAnswered(At(seconds), Service, client, name, 1, status, results));
}
