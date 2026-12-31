using System.Diagnostics;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Hosting;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.IntegrationTests;

/// <summary>Tests mit echten ETW-Sitzungen. Die gemeinsame Sammlung verhindert parallele Läufe.</summary>
[Collection("ETW")]
public sealed class ProcessMonitorEtwTests : IDisposable
{
    private const string NeedsElevation = "Benötigt Administratorrechte.";
    private readonly TestEnvironment _environment = new();
    private readonly string _marker = "marker-" + Guid.NewGuid().ToString("N");

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        if (Environment.IsPrivilegedProcess)
        {
            StopSession(_environment.SessionNames.CoreSession);
            StopSession(_environment.SessionNames.SystemSession);
        }

        _environment.Dispose();
    }

    [Fact]
    public async Task All_short_lived_processes_are_recorded_completely()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, NeedsElevation);

        using (var host = _environment.BuildHost())
        {
            await StartAsync(host);
            await RunTestProgramAsync(100);
            await StopAsync(host);
        }

        AssertRecorded(100);
    }

    [Fact]
    public async Task Externally_stopped_session_is_reported_and_restarted()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, NeedsElevation);

        using (var host = _environment.BuildHost())
        {
            await StartAsync(host);
            StopSession(_environment.SessionNames.CoreSession);
            await WaitForSessionsAsync();
            await RunTestProgramAsync(3);
            await StopAsync(host);
        }

        AssertRecorded(3);
        using var store = _environment.OpenStore();
        var gap = Assert.Single(store.ReadGaps(), gap => gap.Kind == GapKind.SessionEnded);
        Assert.True(gap.EndUtc > gap.TimeUtc);
    }

    [Fact]
    public async Task Orphaned_session_is_taken_over()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, NeedsElevation);
        // Wie nach einem harten Abbruch: Die Sitzung läuft ohne Besitzer weiter.
        using (var orphan = new TraceEventSession(_environment.SessionNames.CoreSession))
        {
            orphan.StopOnDispose = false;
            orphan.EnableProvider("Microsoft-Windows-Kernel-Process", matchAnyKeywords: 0x10);
        }

        Assert.Contains(_environment.SessionNames.CoreSession, TraceEventSession.GetActiveSessionNames());

        using (var host = _environment.BuildHost())
        {
            await StartAsync(host);
            await RunTestProgramAsync(3);
            await StopAsync(host);
        }

        AssertRecorded(3);
        Assert.DoesNotContain(_environment.SessionNames.CoreSession, TraceEventSession.GetActiveSessionNames());
    }

    private async Task StartAsync(IHost host)
    {
        await host.StartAsync(Token);
        await WaitForSessionsAsync();
    }

    private static async Task StopAsync(IHost host)
    {
        // ETW stellt verzögert zu.
        await Task.Delay(TimeSpan.FromSeconds(2), Token);
        await host.StopAsync(Token);
    }

    private async Task WaitForSessionsAsync()
    {
        var watch = Stopwatch.StartNew();
        // Nach einem Abbruch startet der Neustart frühestens nach einer Sekunde.
        await Task.Delay(TimeSpan.FromSeconds(2), Token);
        while (!TraceEventSession.GetActiveSessionNames().Contains(_environment.SessionNames.CoreSession)
            || !TraceEventSession.GetActiveSessionNames().Contains(_environment.SessionNames.SystemSession))
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die ETW-Sitzungen laufen nicht.");
            await Task.Delay(100, Token);
        }

        await Task.Delay(TimeSpan.FromSeconds(1), Token);
    }

    private static void StopSession(string name)
    {
        using var session = TraceEventSession.GetActiveSession(name);
        session?.Stop(noThrow: true);
    }

    private async Task RunTestProgramAsync(int children)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe");
        using var process = Process.Start(path, ["root", _marker, $"{children}"]);
        await process.WaitForExitAsync(Token);
        Assert.Equal(0, process.ExitCode);
    }

    private void AssertRecorded(int children)
    {
        using var store = _environment.OpenStore();
        var processes = store.ReadProcesses()
            .Where(process => process.CommandLine?.Contains(_marker, StringComparison.Ordinal) == true)
            .ToList();
        var root = Assert.Single(processes, process => Has(process, " root "));
        var childProcesses = processes.Where(process => Has(process, " child ")).ToList();
        var leaves = processes.Where(process => Has(process, " leaf ")).ToList();

        Assert.Equal(children, childProcesses.Count);
        Assert.Equal(children, leaves.Count);
        Assert.All(childProcesses, process => AssertProcess(process, 7, root.Key));
        var childKeys = childProcesses.Select(process => process.Key).ToHashSet();
        Assert.All(leaves, process =>
        {
            Assert.Contains(process.ParentKey!.Value, childKeys);
            AssertProcess(process, 9, process.ParentKey!.Value);
        });
    }

    private void AssertProcess(ProcessInfo process, int exitCode, ProcessKey parent)
    {
        Assert.Equal(exitCode, process.ExitCode);
        Assert.NotNull(process.EndedUtc);
        Assert.Equal(parent, process.ParentKey);
        Assert.Equal(AttributionQuality.Exact, process.ParentAttribution);
        Assert.Equal(Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe"), process.ImagePath, ignoreCase: true);
        Assert.DoesNotContain("geheim-" + _marker, process.CommandLine, StringComparison.Ordinal);
    }

    private static bool Has(ProcessInfo process, string role) => process.CommandLine!.Contains(role, StringComparison.Ordinal);
}
