using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

/// <summary>Verhaltensanalyse und Modulquelle mit echten ETW-Sitzungen, Verbindungen nur über Loopback.</summary>
[Collection("ETW")]
public sealed class AnalysisEtwTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    // Unter dem Ausgabeordner: Temp liegt unter \AppData\ und zählt nicht als persönlich.
    private readonly string _folder =
        Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, $"kette-{Guid.NewGuid():N}")).FullName;

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static string TestProgram => Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe");

    public void Dispose()
    {
        _environment.Dispose();
        // Windows gibt eine geladene Bibliothek erst kurz nach dem Prozessende zum Löschen frei.
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                Directory.Delete(_folder, recursive: true);
                return;
            }
            catch (UnauthorizedAccessException) when (attempt < 50)
            {
                Thread.Sleep(200);
            }
        }
    }

    [Fact]
    public async Task Reading_packing_and_sending_raises_one_alert_with_the_chain()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");

        var run = await RunChainAsync(files: 25);

        var alert = Assert.Single(run.Alerts, alert => alert.Level >= RiskLevel.High);
        Assert.Equal(run.Sender, alert.Process.ProcessId);
        var steps = alert.Steps.Where(step => step.Indicator is not null).ToDictionary(step => step.Indicator!.Value);
        Assert.Equal(run.Reader, steps[IndicatorKind.ManyPersonalFiles].Process!.Value.ProcessId);
        Assert.Equal(run.Reader, steps[IndicatorKind.ArchiveAfterRead].Process!.Value.ProcessId);
        Assert.Equal(run.Sender, steps[IndicatorKind.ArchiveHandover].Process!.Value.ProcessId);
        Assert.Equal(run.Sender, steps[IndicatorKind.UploadAfterRead].Process!.Value.ProcessId);
        Assert.InRange(steps[IndicatorKind.UploadAfterRead].Bytes!.Value, run.ArchiveBytes, run.ArchiveBytes + 1024);

        using var store = _environment.OpenStore();
        Assert.Contains(store.ReadConnections(), row => row.ProcessId == run.Sender && row.RemotePort == run.Port);
    }

    [Fact]
    public async Task Sending_three_files_raises_nothing_from_medium_up()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");

        var run = await RunChainAsync(files: 3);

        Assert.DoesNotContain(run.Alerts, alert => alert.Level >= RiskLevel.Medium);
    }

    [Fact]
    public async Task Loaded_library_arrives_with_process_id_and_path()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        // Eine Kopie einer harmlosen Systembibliothek in einem eigenen Ordner.
        var library = Path.Combine(_folder, "version.dll");
        File.Copy(Path.Combine(Environment.SystemDirectory, "version.dll"), library);
        var buffer = new ActivityBuffer();
        buffer.Ready.SetResult(true);
        using var monitor = new ModuleMonitor(
            buffer, _environment.SessionNames, Options.Create(new AnalysisOptions()), NullLogger<ModuleMonitor>.Instance);
        await monitor.StartAsync(Token);
        await WaitForSessionsAsync(_environment.SessionNames.ModuleSession);
        // Die Sitzung ist sichtbar, bevor der Anbieter sicher liefert.
        await Task.Delay(TimeSpan.FromSeconds(1), Token);

        using var program = Start("load-module", library);
        try
        {
            Assert.Equal("geladen", await program.StandardOutput.ReadLineAsync(Token));
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));

            var module = await buffer.Modules.Reader.ReadAsync(timeout.Token);
            while (module.ProcessId != program.Id || !module.Path.Equals(library, StringComparison.OrdinalIgnoreCase))
            {
                module = await buffer.Modules.Reader.ReadAsync(timeout.Token);
            }
        }
        finally
        {
            await monitor.StopAsync(Token);
            program.Kill();
            await program.WaitForExitAsync(CancellationToken.None);
        }
    }

    private async Task<Run> RunChainAsync(int files)
    {
        for (var i = 0; i < files; i++)
        {
            await File.WriteAllBytesAsync(Path.Combine(_folder, $"datei{i}.docx"), RandomNumberGenerator.GetBytes(4000), Token);
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var program = Start("chain", _folder, port.ToString(CultureInfo.InvariantCulture));
        int sender;
        long received = 0;
        try
        {
            Assert.Equal("ready", await program.StandardOutput.ReadLineAsync(Token));
            using var host = _environment.BuildHost(new AnalysisSources(IsExternal: address => address == "127.0.0.1"));
            await host.StartAsync(Token);
            var names = _environment.SessionNames;
            await WaitForSessionsAsync(names.CoreSession, names.SystemSession, names.FileSession, names.NetworkSession);
            // Zeit für den Bestand.
            await Task.Delay(TimeSpan.FromSeconds(3), Token);

            var accept = listener.AcceptTcpClientAsync(Token);
            await program.StandardInput.WriteLineAsync("go");
            sender = int.Parse((await program.StandardOutput.ReadLineAsync(Token))!, CultureInfo.InvariantCulture);
            using (var client = await accept)
            {
                var stream = client.GetStream();
                var chunk = new byte[65536];
                int read;
                while ((read = await stream.ReadAsync(chunk, Token)) > 0)
                {
                    received += read;
                }

                // Der Sender läuft weiter, bis seine Prüfsumme sicher bestimmt ist.
                await Task.Delay(TimeSpan.FromSeconds(3), Token);
            }

            // ETW stellt verzögert zu, und Zugriffe werden 3 s zurückgehalten.
            await Task.Delay(TimeSpan.FromSeconds(6), Token);
            await host.StopAsync(Token);
        }
        finally
        {
            program.Kill(entireProcessTree: true);
        }

        using var store = _environment.OpenStore();
        TestContext.Current.TestOutputHelper?.WriteLine($"Lücken: {string.Join("; ", store.ReadGaps())}");
        // Die Überwachung ist systemweit; nur das Testprogramm zählt.
        var alerts = store.ReadAlerts()
            .Where(alert => alert.Program.Equals(TestProgram, StringComparison.OrdinalIgnoreCase))
            .ToList();
        foreach (var alert in alerts)
        {
            TestContext.Current.TestOutputHelper?.WriteLine(Analysis.AlertText.Format(alert, Core.Text.Texts.German));
        }

        return new Run(program.Id, sender, port, received, alerts);
    }

    private static async Task WaitForSessionsAsync(params string[] expected)
    {
        var watch = Stopwatch.StartNew();
        while (expected.Except(TraceEventSession.GetActiveSessionNames()).Any())
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die ETW-Sitzungen laufen nicht.");
            await Task.Delay(100, Token);
        }
    }

    private static Process Start(params string[] arguments) => Process.Start(new ProcessStartInfo(TestProgram, arguments)
    {
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
    })!;

    private sealed record Run(int Reader, int Sender, int Port, long ArchiveBytes, IReadOnlyList<Alert> Alerts);
}
