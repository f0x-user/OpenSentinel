using Microsoft.Extensions.Logging.Abstractions;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;
using OpenSentinel.Processes;
using OpenSentinel.RegistryMonitoring;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

/// <summary>Verarbeitungskette ohne ETW: Ereignisse bis in die Datenbank, auch ohne Administratorrechte.</summary>
public sealed class ProcessRecorderTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Events_end_up_in_the_database()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        var now = DateTime.UtcNow;
        var image = Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe");

        using (var store = _environment.OpenStore())
        {
            // Rest eines früheren Laufs ohne Ende.
            store.Save([new ProcessInfo { Key = new ProcessKey(99, now.AddDays(-1)) }], []);
            await using var inspector = new FileInspector();
            var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, NullLogger.Instance);

            recorder.BeginRundown(now);
            recorder.Handle(new CommandLineObserved(now, 5, "a --token abc", false), now);
            recorder.Handle(new ProcessStarted(now, 5, 1, now, 0, null, 1, false, image, false), now);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await inspector.Results.WaitToReadAsync(timeout.Token);
            recorder.Handle(new ProcessStopped(now, 5, 1, now, now.AddSeconds(1), 3), now);
            recorder.Tick(now.AddSeconds(5));
            recorder.Flush();
        }

        using var result = _environment.OpenStore();
        var processes = result.ReadProcesses();
        var process = processes.Single(entry => entry.Key.ProcessId == 5);
        Assert.Equal("a --token ***", process.CommandLine);
        Assert.Equal(3, process.ExitCode);
        Assert.Equal(64, process.Inspection!.Sha256!.Length);
        Assert.NotNull(processes.Single(entry => entry.Key.ProcessId == 99).EndedUtc);
    }

    [Fact]
    public async Task Activities_are_attributed_classified_and_stored_with_resolved_paths()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        var now = DateTime.UtcNow;

        using (var store = _environment.OpenStore())
        {
            await using var inspector = new FileInspector();
            var paths = new DevicePathResolver(letter => letter == 'C' ? @"\Device\HarddiskVolume3" : null, TimeProvider.System);
            var recorder = new ProcessRecorder(store, paths, inspector, NullLogger.Instance);
            recorder.Handle(new ProcessStarted(now, 5, 1, now, 0, null, 1, false, "", false), now);

            recorder.Handle(new FileAccessRecord(
                5, now, now, @"\Device\HarddiskVolume3\t\a.txt", @"\Device\HarddiskVolume3\t\a.kdbx",
                new FileCounters { Renames = 1 }, AttributionQuality.Inferred));
            recorder.Handle(new FileAccessRecord(
                6, now, now, "", "", new FileCounters { Writes = 1 }, AttributionQuality.Exact));
            recorder.Handle(new RegistryAccessRecord(
                5, now, @"HKLM\SYSTEM\ControlSet001\Services\x", "ImagePath", new RegistryCounters { SetValues = 1 }));
            recorder.Flush();
        }

        using var result = _environment.OpenStore();
        var files = result.ReadFileActivity();
        var renamed = files.Single(row => row.Key.ProcessId == 5);
        Assert.Equal((@"C:\t\a.txt", @"C:\t\a.kdbx"), (renamed.Key.Path, renamed.Key.NewPath));
        Assert.Equal(FileCategory.Credential, renamed.Category);
        Assert.Equal((now, AttributionQuality.Inferred), (renamed.Key.ProcessCreatedUtc, renamed.Key.Attribution));
        var unknown = files.Single(row => row.Key.ProcessId == 6);
        Assert.Equal((null, AttributionQuality.Unknown), (unknown.Key.ProcessCreatedUtc, unknown.Key.Attribution));
        var registry = Assert.Single(result.ReadRegistryActivity());
        Assert.Equal((RegistryCategory.Service, AttributionQuality.Exact), (registry.Category, registry.Key.Attribution));
    }
}
