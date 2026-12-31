using System.Diagnostics;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Hosting;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.IntegrationTests;

/// <summary>Netzwerk- und DNS-Überwachung mit echten ETW-Sitzungen, Verbindungen nur über Loopback.</summary>
[Collection("ETW")]
public sealed class NetworkEtwTests : IDisposable
{
    private const uint NameDoesNotExist = 9003;
    private readonly TestEnvironment _environment = new();

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Connections_and_queries_are_attributed_on_both_sides_and_fake_answers_are_not()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        var name = $"{Guid.NewGuid():N}.invalid";
        var fakeName = $"{Guid.NewGuid():N}.invalid";
        int[] ports;
        int refused;
        ProcessKey server;
        ProcessKey client;

        using (var serverProgram = StartTestProgram("net-server"))
        {
            Process? clientProgram = null;
            try
            {
                var line = await serverProgram.StandardOutput.ReadLineAsync(Token);
                ports = [.. line!.Split(' ').Select(port => int.Parse(port, CultureInfo.InvariantCulture))];
                clientProgram = StartTestProgram(["net-client", .. line.Split(' '), name]);
                Assert.Equal("ready", await clientProgram.StandardOutput.ReadLineAsync(Token));
                server = new ProcessKey(serverProgram.Id, serverProgram.StartTime.ToUniversalTime());
                client = new ProcessKey(clientProgram.Id, clientProgram.StartTime.ToUniversalTime());

                using var host = _environment.BuildHost();
                await StartAsync(host);
                await clientProgram.StandardInput.WriteLineAsync("go");
                refused = int.Parse((await clientProgram.StandardOutput.ReadLineAsync(Token))!, CultureInfo.InvariantCulture);
                // Die Auflösung im Client kann länger dauern als die Antwort des DNS-Dienstes.
                await WaitForQueryAsync(name);
                using (var fake = StartTestProgram("fake-dns", fakeName, client.ProcessId.ToString(CultureInfo.InvariantCulture)))
                {
                    await fake.WaitForExitAsync(Token);
                    Assert.Equal(0, fake.ExitCode);
                }

                // ETW stellt verzögert zu.
                await Task.Delay(TimeSpan.FromSeconds(2), Token);
                await host.StopAsync(Token);
            }
            finally
            {
                clientProgram?.Kill();
                clientProgram?.Dispose();
                serverProgram.Kill();
            }
        }

        using var store = _environment.OpenStore();
        TestContext.Current.TestOutputHelper?.WriteLine($"Lücken: {string.Join("; ", store.ReadGaps())}");
        AssertConnections(store, client, server, ports, refused);

        var queries = store.ReadDnsQueries();
        var query = Assert.Single(queries, query => query.Name == name && query.Status == NameDoesNotExist && query.Type == 1);
        Assert.Equal((client.ProcessId, (DateTime?)client.CreatedUtc), (query.ProcessId, query.ProcessCreatedUtc));
        Assert.DoesNotContain(queries, query => query.Name == fakeName);
        Assert.Contains(store.ReadGaps(), gap => gap.Kind == GapKind.UntrustedEvents && gap.Source == GapSource.Network);
    }

    private static void AssertConnections(ProcessStore store, ProcessKey client, ProcessKey server, int[] ports, int refused)
    {
        var all = store.ReadConnections();
        var clientRows = all.Where(row => row.ProcessId == client.ProcessId).ToList();
        var serverRows = all.Where(row => row.ProcessId == server.ProcessId).ToList();
        Assert.All(clientRows, row => Assert.Equal((client.CreatedUtc, AttributionQuality.Exact), (row.ProcessCreatedUtc!.Value, row.Attribution)));
        Assert.All(serverRows, row => Assert.Equal((server.CreatedUtc, AttributionQuality.Exact), (row.ProcessCreatedUtc!.Value, row.Attribution)));

        foreach (var (port, address, early) in new[] { (ports[0], "127.0.0.1", true), (ports[1], "::1", false) })
        {
            var outbound = clientRows.Where(row => row.Protocol == NetworkProtocol.Tcp && row.RemotePort == port).ToList();
            var inbound = serverRows.Where(row => row.Protocol == NetworkProtocol.Tcp && row.LocalPort == port).ToList();
            AssertTcp(outbound, address, ConnectionDirection.Outbound, early, sent: 12_345, received: 54_321);
            AssertTcp(inbound, address, ConnectionDirection.Inbound, early, sent: 54_321, received: 12_345);
        }

        foreach (var (port, address) in new[] { (ports[2], "127.0.0.1"), (ports[3], "::1") })
        {
            var sending = Assert.Single(clientRows, row => row.Protocol == NetworkProtocol.Udp && row.RemotePort == port);
            var receiving = Assert.Single(serverRows, row => row.Protocol == NetworkProtocol.Udp && row.LocalPort == port);
            Assert.Equal((address, address), (sending.RemoteAddress, receiving.LocalAddress));
            Assert.Equal((5 * 777L, 5 * 333L, 5L, 5L), (sending.BytesSent, sending.BytesReceived, sending.SendCount, sending.ReceiveCount));
            Assert.Equal((5 * 333L, 5 * 777L, 5L, 5L), (receiving.BytesSent, receiving.BytesReceived, receiving.SendCount, receiving.ReceiveCount));
            Assert.Equal(sending.LocalPort, receiving.RemotePort);
        }

        var attempt = Assert.Single(clientRows, row => row.Protocol == NetworkProtocol.Tcp && row.RemotePort == refused);
        Assert.True(attempt.Failed);
        Assert.Equal((ConnectionDirection.Outbound, (DateTime?)null), (attempt.Direction, attempt.StartedUtc));
        Assert.NotNull(attempt.EndedUtc);
    }

    // Auf dem ersten Port liegt zusätzlich die vor dem Dienststart geöffnete Verbindung.
    private static void AssertTcp(
        List<NetworkConnection> rows, string address, ConnectionDirection direction, bool early, long sent, long received)
    {
        Assert.Equal(early ? 2 : 1, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal((address, address), (row.LocalAddress, row.RemoteAddress));
            Assert.Equal((sent, received, false), (row.BytesSent, row.BytesReceived, row.Failed));
            Assert.NotNull(row.EndedUtc);
        });
        var opened = Assert.Single(rows, row => row.StartedUtc is not null);
        Assert.Equal(direction, opened.Direction);
        Assert.All(rows.Where(row => row != opened), row => Assert.Equal(ConnectionDirection.Unknown, row.Direction));
    }

    private static Process StartTestProgram(params string[] arguments) =>
        Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe"), arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        })!;

    private async Task StartAsync(IHost host)
    {
        await host.StartAsync(Token);
        var names = _environment.SessionNames;
        string[] expected = [names.CoreSession, names.SystemSession, names.NetworkSession];
        var watch = Stopwatch.StartNew();
        while (expected.Except(TraceEventSession.GetActiveSessionNames()).Any())
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die ETW-Sitzungen laufen nicht.");
            await Task.Delay(100, Token);
        }

        // Zeit für den Bestand der Prozesse.
        await Task.Delay(TimeSpan.FromSeconds(3), Token);
    }

    // Liest nur; eine zweite ProcessStore-Instanz würde während des Dienstes selbst aufräumen.
    private async Task WaitForQueryAsync(string name)
    {
        var database = Path.Combine(_environment.DataDirectory, ProcessStore.FileName);
        using var connection = new SqliteConnection($"Data Source={database};Mode=ReadOnly;Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM dns_queries WHERE name = $name AND status = $status";
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$status", (long)NameDoesNotExist);
        var watch = Stopwatch.StartNew();
        while ((long)command.ExecuteScalar()! == 0)
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), "Die DNS-Anfrage ist nicht gespeichert.");
            await Task.Delay(200, Token);
        }
    }
}
