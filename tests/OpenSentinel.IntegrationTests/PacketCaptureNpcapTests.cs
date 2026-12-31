using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Win32;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.Network.Capture;
using OpenSentinel.Service;
using OpenSentinel.UnitTests;

namespace OpenSentinel.IntegrationTests;

/// <summary>Paketmitschnitt mit dem echten Npcap auf seinem Loopback-Adapter.</summary>
[Collection("ETW")]
public sealed class PacketCaptureNpcapTests : IDisposable
{
    private const int Headers = 4 + 20;
    private readonly TestEnvironment _environment = new();

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Known_traffic_and_a_server_name_are_captured()
    {
        SkipUnlessNpcapIsUsable();
        var packets = new ConcurrentQueue<PacketRecord>();
        var flows = new List<PacketFlow>();
        using var capture = new PacketCapture(packets.Enqueue, [PacketCapture.LoopbackAdapter]);
        Assert.Equal(CaptureStart.Started, capture.Start());
        Assert.Equal(1, capture.AdapterCount);
        Assert.Empty(capture.OpenFailures);
        AssertLibraryComesFromTheNpcapFolder();

        using var server = Start("net-server");
        int tcp;
        int udp;
        int hello;
        try
        {
            var ports = (await server.StandardOutput.ReadLineAsync(Token))!.Split(' ');
            (tcp, udp) = (int.Parse(ports[0], CultureInfo.InvariantCulture), int.Parse(ports[2], CultureInfo.InvariantCulture));
            using (var client = Start("traffic", ports[0], ports[2]))
            {
                await client.WaitForExitAsync(Token);
                Assert.Equal(0, client.ExitCode);
            }

            hello = await SendClientHelloAsync();
            // Npcap stellt gepuffert zu; gewartet wird auf das Erwartete, nicht eine feste Zeit.
            var watch = Stopwatch.StartNew();
            while (!(flows.Any(flow => flow.RemotePort == hello && flow.ServerName is not null)
                && flows.Where(flow => flow.LocalPort == udp).Sum(flow => flow.PacketsSent) >= 5
                && Payload(packets, tcp) >= 12_345))
            {
                Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), "Der Mitschnitt liefert nicht alle Pakete.");
                await Task.Delay(100, Token);
                flows.AddRange(capture.TakeFlows());
            }
        }
        finally
        {
            server.Kill();
        }

        capture.Stop();
        flows.AddRange(capture.TakeFlows());
        Assert.Null(capture.Failure);
        Assert.Equal(0, capture.ReadCounters().ReadErrors);
        TestContext.Current.TestOutputHelper?.WriteLine($"Zähler: {capture.ReadCounters()}");

        // TCP: Nutzdaten in beide Richtungen und dieselben Endpunkte.
        Assert.Equal(12_345, Payload(packets, tcp));
        Assert.Equal(54_321, packets.Where(packet => packet.LocalPort == tcp && !packet.Flags.HasFlag(TcpControl.Syn))
            .Sum(packet => packet.Length - Headers - 20));
        var outbound = packets.First(packet => packet.RemotePort == tcp);
        Assert.Equal(("127.0.0.1", "127.0.0.1", 6), (outbound.LocalAddress, outbound.RemoteAddress, outbound.Protocol));
        Assert.Equal(ConnectionDirection.Outbound, outbound.Direction);
        Assert.Equal(1, flows.Where(flow => flow.Protocol == 6 && flow.RemotePort == tcp).Sum(flow => flow.SynCount));

        // UDP: fünf Datagramme je Richtung mit bekannter Größe.
        var sent = flows.Where(flow => flow.Protocol == 17 && flow.RemotePort == udp).ToList();
        var answered = flows.Where(flow => flow.Protocol == 17 && flow.LocalPort == udp).ToList();
        Assert.Equal((5L, 5L * (Headers + 8 + 777)), (sent.Sum(flow => flow.PacketsSent), sent.Sum(flow => flow.BytesSent)));
        Assert.Equal((5L, 5L * (Headers + 8 + 333)), (answered.Sum(flow => flow.PacketsSent), answered.Sum(flow => flow.BytesSent)));

        var named = Assert.Single(flows, flow => flow.RemotePort == hello && flow.ServerName is not null);
        Assert.Equal(("name.example", "h2", 0x0304), (named.ServerName, named.Alpn, named.TlsVersion));
        Assert.Contains(packets, packet => packet.RemotePort == hello && packet.Info == "TLS name.example (ALPN h2)");
    }

    [Fact]
    public async Task Monitor_forwards_packets_and_flows_and_ends_cleanly()
    {
        SkipUnlessNpcapIsUsable();
        var buffer = new ActivityBuffer();
        var log = new ListLogger();
        using var monitor = Monitor(buffer, log, new PacketCaptureSources([PacketCapture.LoopbackAdapter]));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        var run = monitor.CaptureAsync(stop.Token);
        using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var sender = new UdpClient();
        var port = ((IPEndPoint)receiver.Client.LocalEndPoint!).Port;

        var watch = Stopwatch.StartNew();
        var flow = false;
        var packet = false;
        while (!(flow && packet))
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), "Der Dienstteil liefert nichts.");
            await sender.SendAsync(new byte[10], new IPEndPoint(IPAddress.Loopback, port), Token);
            await Task.Delay(100, Token);
            while (buffer.Packets.Reader.TryRead(out var next))
            {
                packet |= next.RemotePort == port;
            }

            while (buffer.PacketFlows.Reader.TryRead(out var next))
            {
                flow |= next.RemotePort == port;
            }
        }

        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10), Token);

        Assert.Contains(log.Entries, entry => entry.Id == 1500);
        Assert.Contains(log.Entries, entry => entry.Id == 1501);
        Assert.Equal(AdminOnly() != 1, log.Entries.Any(entry => entry.Id == 1505));
        Assert.False(buffer.Gaps.Reader.TryRead(out _));
    }

    [Fact]
    public async Task Missing_npcap_is_one_warning_and_no_exception()
    {
        var buffer = new ActivityBuffer();
        var log = new ListLogger();
        using var monitor = Monitor(buffer, log, new PacketCaptureSources(NpcapDirectory: _environment.DataDirectory));

        await monitor.CaptureAsync(Token).WaitAsync(TimeSpan.FromSeconds(10), Token);

        Assert.Equal((LogLevel.Warning, 1502), Assert.Single(log.Entries));
        Assert.False(buffer.Gaps.Reader.TryRead(out _));
    }

    [Fact]
    public async Task Without_an_adapter_the_reason_is_logged_and_recorded_as_a_gap()
    {
        SkipUnlessNpcapIsUsable();
        var buffer = new ActivityBuffer();
        var log = new ListLogger();
        using var monitor = Monitor(buffer, log, new PacketCaptureSources(["kein solcher Adapter"]));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);

        var run = monitor.CaptureAsync(stop.Token);
        var watch = Stopwatch.StartNew();
        while (log.Entries.Count == 0)
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "Kein Protokolleintrag.");
            await Task.Delay(50, Token);
        }

        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10), Token);

        Assert.All(log.Entries, entry => Assert.Equal(1503, entry.Id));
        Assert.True(buffer.Gaps.Reader.TryRead(out var gap));
        Assert.Equal((GapKind.SessionEnded, GapSource.Packets), (gap.Kind, gap.Source));
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    [InlineData(null, false)]
    public void Only_admin_only_1_counts_as_restricted(int? value, bool restricted) =>
        Assert.Equal(restricted, PacketMonitor.IsRestricted(value));

    [Fact]
    public async Task Service_with_enabled_capture_starts_and_stops_cleanly()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        using var host = _environment.BuildHost("--OpenSentinel:PacketCapture:Enabled=true");

        await host.StartAsync(Token);
        await Task.Delay(TimeSpan.FromSeconds(3), Token);
        await host.StopAsync(Token).WaitAsync(TimeSpan.FromSeconds(20), Token);

        using var store = _environment.OpenStore();
        Assert.DoesNotContain(store.ReadGaps(), gap => gap.Source == GapSource.Packets && gap.Kind == GapKind.ReadError);
    }

    [Fact]
    public void Capture_is_off_unless_enabled()
    {
        using var shipped = _environment.BuildHost();
        using var enabled = _environment.BuildHost("--OpenSentinel:PacketCapture:Enabled=true");

        Assert.False(shipped.Services.GetRequiredService<IOptions<PacketCaptureOptions>>().Value.Enabled);
        Assert.True(enabled.Services.GetRequiredService<IOptions<PacketCaptureOptions>>().Value.Enabled);
    }

    [Theory]
    [InlineData("--OpenSentinel:PacketCapture:Enable=true", "Enable")]
    [InlineData("--OpenSentinel:PacketCapture:Enabled=ja", "Enabled")]
    public async Task Invalid_capture_setting_prevents_start(string argument, string expected)
    {
        using var host = _environment.BuildHost(argument);

        var exception = await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync(Token));

        Assert.Contains(expected, exception.ToString(), StringComparison.Ordinal);
    }

    private static PacketMonitor Monitor(ActivityBuffer buffer, ListLogger log, PacketCaptureSources sources) =>
        new(buffer, Options.Create(new PacketCaptureOptions { Enabled = true }), sources, log);

    private static int? AdminOnly() => Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap\Parameters", "AdminOnly", null) as int?;

    // Sichtbar übersprungen, wenn Npcap fehlt oder nur Administratoren mitschneiden dürfen.
    private static void SkipUnlessNpcapIsUsable()
    {
        Assert.SkipUnless(File.Exists(Path.Combine(NpcapLibrary.DefaultDirectory, "wpcap.dll")), "Npcap ist nicht installiert.");
        Assert.SkipUnless(Environment.IsPrivilegedProcess || AdminOnly() != 1, "Npcap erlaubt nur Administratoren den Mitschnitt.");
    }

    private static void AssertLibraryComesFromTheNpcapFolder()
    {
        using var process = Process.GetCurrentProcess();
        var libraries = process.Modules.Cast<ProcessModule>()
            .Where(module => module.ModuleName.Equals("wpcap.dll", StringComparison.OrdinalIgnoreCase)
                || module.ModuleName.Equals("Packet.dll", StringComparison.OrdinalIgnoreCase))
            .Select(module => module.FileName)
            .ToList();
        Assert.Equal(2, libraries.Count);
        Assert.All(libraries, path => Assert.StartsWith(NpcapLibrary.DefaultDirectory, path, StringComparison.OrdinalIgnoreCase));
    }

    // Nutzdaten in Richtung des Serverports: Länge ohne Kopfdaten; nur beim SYN hat TCP hier Optionen.
    private static int Payload(IEnumerable<PacketRecord> packets, int serverPort) => packets
        .Where(packet => packet.Protocol == 6 && packet.RemotePort == serverPort && !packet.Flags.HasFlag(TcpControl.Syn))
        .Sum(packet => packet.Length - Headers - 20);

    // Ein selbst gebautes ClientHello, auf zwei Segmente verteilt.
    private static async Task<int> SendClientHelloAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, port, Token);
        using var accepted = await listener.AcceptTcpClientAsync(Token);
        var bytes = PacketBytes.ClientHello("name.example", ["h2"], [0x0304], padding: 1800);
        var received = new byte[bytes.Length];
        await client.GetStream().WriteAsync(bytes.AsMemory(0, 1400), Token);
        await accepted.GetStream().ReadExactlyAsync(received.AsMemory(0, 1400), Token);
        await client.GetStream().WriteAsync(bytes.AsMemory(1400), Token);
        await accepted.GetStream().ReadExactlyAsync(received.AsMemory(1400), Token);
        return port;
    }

    private static Process Start(params string[] arguments) =>
        Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe"), arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        })!;

    private sealed class ListLogger : ILogger<PacketMonitor>
    {
        private readonly ConcurrentQueue<(LogLevel Level, int Id)> _entries = new();

        public IReadOnlyList<(LogLevel Level, int Id)> Entries => [.. _entries];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            _entries.Enqueue((logLevel, eventId.Id));
    }
}
