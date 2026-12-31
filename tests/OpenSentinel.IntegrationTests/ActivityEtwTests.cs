using System.Diagnostics;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.IntegrationTests;

/// <summary>Datei- und Registry-Überwachung mit echten ETW-Sitzungen.</summary>
[Collection("ETW")]
public sealed class ActivityEtwTests : IDisposable
{
    private const string NeedsElevation = "Benötigt Administratorrechte.";
    private readonly TestEnvironment _environment = new();
    private readonly string _folder = Directory.CreateTempSubdirectory("OpenSentinel-Aktion-").FullName;
    private readonly string _testKey = $@"Software\OpenSentinel-Test-{Guid.NewGuid():N}";

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        try
        {
            _environment.Dispose();
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(_testKey, throwOnMissingSubKey: false);
            // Ein Fehlschlag kann eine schreibgeschützte Datei zurücklassen.
            foreach (var file in Directory.EnumerateFiles(_folder, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }

            Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public async Task File_and_registry_actions_are_attributed_with_exact_byte_counts()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, NeedsElevation);
        Directory.CreateDirectory(In("sub"));
        foreach (var (name, length) in new[]
        {
            ("held.bin", 10_000), ("read.bin", 54_321), ("open.bin", 100), ("rename.bin", 100), ("move.bin", 100),
            ("copy.bin", 7000), ("attr.bin", 100), ("delete.bin", 100),
        })
        {
            await File.WriteAllBytesAsync(In(name), new byte[length], Token);
        }

        ProcessKey child;
        using (var program = StartTestProgram(redirect: true, "activity", _folder, _testKey))
        {
            try
            {
                Assert.Equal("ready", await program.StandardOutput.ReadLineAsync(Token));
                child = new ProcessKey(program.Id, program.StartTime.ToUniversalTime());
                using var host = _environment.BuildHost();
                await StartAsync(host);
                await program.StandardInput.WriteLineAsync("go");
                await program.WaitForExitAsync(Token);
                Assert.Equal(0, program.ExitCode);
                await StopAsync(host);
            }
            finally
            {
                if (!program.HasExited)
                {
                    program.Kill();
                }
            }
        }

        using var store = _environment.OpenStore();
        var unnamed = string.Join(
            "; ",
            store.ReadFileActivity().Where(row => row.Key.ProcessId == child.ProcessId && row.Key.Path.Length == 0));
        TestContext.Current.TestOutputHelper?.WriteLine($"Lücken: {string.Join("; ", store.ReadGaps())}. Ohne Pfad: {unnamed}");
        AssertFiles([.. store.ReadFileActivity().Where(row => row.Key.ProcessId == child.ProcessId)], child);
        AssertRegistry([.. store.ReadRegistryActivity().Where(row => row.Key.ProcessId == child.ProcessId)], child);
    }

    [Fact]
    public async Task Externally_stopped_file_session_is_restarted_without_a_gap_in_process_monitoring()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, NeedsElevation);
        int processId;

        using (var host = _environment.BuildHost())
        {
            await StartAsync(host);
            TestEnvironment.StopSession(_environment.SessionNames.FileSession);
            // Der Neustart beginnt frühestens nach einer Sekunde und lädt dann den Bestand.
            await Task.Delay(TimeSpan.FromSeconds(2), Token);
            await WaitForSessionsAsync();
            using var program = StartTestProgram(redirect: false, "write", _folder);
            processId = program.Id;
            await program.WaitForExitAsync(Token);
            Assert.Equal(0, program.ExitCode);
            await StopAsync(host);
        }

        using var store = _environment.OpenStore();
        var gaps = store.ReadGaps();
        var gap = Assert.Single(gaps, gap => gap.Kind == GapKind.SessionEnded);
        Assert.Equal(GapSource.File, gap.Source);
        Assert.True(gap.EndUtc > gap.TimeUtc);
        Assert.Equal(
            2222,
            store.ReadFileActivity()
                .Where(row => row.Key.ProcessId == processId && Same(row.Key.Path, In("nachher.bin")))
                .Sum(row => row.Counters.BytesWritten));
    }

    private void AssertFiles(List<FileActivity> rows, ProcessKey child)
    {
        Assert.All(rows, row =>
        {
            Assert.Equal(child.CreatedUtc, row.Key.ProcessCreatedUtc);
            Assert.NotEqual(AttributionQuality.Unknown, row.Key.Attribution);
        });

        FileCounters Of(string name) => rows
            .Where(row => !row.Key.IsSummary && Same(row.Key.Path, In(name)))
            .Aggregate(default(FileCounters), (sum, row) => sum + row.Counters);

        Assert.Equal((1L, 12_345L), (Of("created.bin").Creates, Of("created.bin").BytesWritten));
        Assert.Equal(54_321, Of("read.bin").BytesRead);
        Assert.Equal(1000, Of("held.bin").BytesRead);
        var opened = Of("open.bin");
        Assert.True(opened.Opens > 0);
        Assert.Equal((0L, 0L), (opened.BytesRead, opened.BytesWritten));
        AssertRenamed("rename.bin", "renamed.bin");
        AssertRenamed("move.bin", @"sub\moved.bin");
        Assert.True(Of("copy.bin").Opens > 0);
        Assert.Equal((1L, 7000L), (Of("copy2.bin").Creates, Of("copy2.bin").BytesWritten));
        Assert.True(Of("attr.bin").AttributeChanges > 0);
        Assert.Equal(1, Of("delete.bin").Deletes);
        Assert.Equal((1L, 10L), (Of("onclose.tmp").Deletes, Of("onclose.tmp").BytesWritten));

        void AssertRenamed(string from, string to)
        {
            var row = Assert.Single(rows, row => row.Counters.Renames > 0 && Same(row.Key.Path, In(from)));
            Assert.Equal(In(to), row.Key.NewPath, ignoreCase: true);
        }
    }

    private void AssertRegistry(List<RegistryActivity> rows, ProcessKey child)
    {
        Assert.All(rows, row =>
        {
            Assert.Equal(child.CreatedUtc, row.Key.ProcessCreatedUtc);
            // Windows greift nach dem Prozessende noch in seinem Namen zu; das gilt als abgeleitet.
            Assert.NotEqual(AttributionQuality.Unknown, row.Key.Attribution);
            if (row.Key.Path.Contains(_testKey, StringComparison.OrdinalIgnoreCase))
            {
                Assert.Equal(AttributionQuality.Exact, row.Key.Attribution);
            }
        });

        RegistryCounters Of(string key, string value) => rows
            .Where(row => !row.Key.IsSummary
                && row.Key.Path.StartsWith(@"HKU\", StringComparison.Ordinal)
                && row.Key.Path.EndsWith($@"\{_testKey}\{key}", StringComparison.OrdinalIgnoreCase)
                && Same(row.Key.ValueName, value))
            .Aggregate(default(RegistryCounters), (sum, row) => sum + row.Counters);

        Assert.True(Of("neu", "").Creates > 0);
        Assert.Equal(1, Of("neu", "wert").SetValues);
        Assert.Equal(1, Of("neu", "wert").DeleteValues);
        Assert.True(Of("neu", "").Deletes > 0);
        Assert.Equal(1, Of("held", "spaet").SetValues);
        // Lesen außerhalb der überwachten Kategorien steht in der Sammelzeile.
        Assert.True(rows.Where(row => row.Key.IsSummary).Sum(row => row.Counters.ReadValues) > 0);
    }

    private static bool Same(string left, string right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private string In(string name) => Path.Combine(_folder, name);

    private static Process StartTestProgram(bool redirect, params string[] arguments) =>
        Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe"), arguments)
        {
            RedirectStandardInput = redirect,
            RedirectStandardOutput = redirect,
        })!;

    private async Task StartAsync(IHost host)
    {
        await host.StartAsync(Token);
        await WaitForSessionsAsync();
    }

    private async Task WaitForSessionsAsync()
    {
        var names = _environment.SessionNames;
        string[] expected = [names.CoreSession, names.SystemSession, names.FileSession, names.RegistrySession];
        var watch = Stopwatch.StartNew();
        while (expected.Except(TraceEventSession.GetActiveSessionNames()).Any())
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die ETW-Sitzungen laufen nicht.");
            await Task.Delay(100, Token);
        }

        // Zeit für den Bestand.
        await Task.Delay(TimeSpan.FromSeconds(3), Token);
    }

    private static async Task StopAsync(IHost host)
    {
        // ETW stellt verzögert zu.
        await Task.Delay(TimeSpan.FromSeconds(2), Token);
        await host.StopAsync(Token);
    }
}
