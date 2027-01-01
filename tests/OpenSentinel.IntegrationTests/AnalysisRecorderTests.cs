using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;
using OpenSentinel.Processes;
using OpenSentinel.Service;
using OpenSentinel.Storage;

namespace OpenSentinel.IntegrationTests;

/// <summary>Analyse im Dienst ohne ETW: vom Ereignis bis zur gespeicherten, gemeldeten und ausgegebenen Warnung.</summary>
public sealed class AnalysisRecorderTests : IDisposable
{
    private const string Documents = @"C:\Users\a\Documents";
    private const string Zip = @"C:\Users\a\AppData\Local\Temp\x.zip";
    private const string Ip = "93.184.216.34";

    private readonly TestEnvironment _environment = new();
    private readonly CapturedLog _log = new();
    private readonly Clock _clock = new();

    public void Dispose() => _environment.Dispose();

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    // Eine nicht signierte Datei; ohne Signaturprüfer im Test gilt sie als nicht prüfbar, also unbekannt.
    private static string UnsignedProgram => Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe");

    [Fact]
    public async Task Full_chain_is_stored_logged_without_details_and_readable_after_reopening()
    {
        await RunChainAsync();

        using var store = _environment.OpenStore();
        var alert = Assert.Single(store.ReadAlerts());
        Assert.True(alert.Level >= RiskLevel.High, alert.Reason.ToStorage());
        Assert.Equal(UnsignedProgram, alert.Program);
        Assert.Equal(11, alert.Process.ProcessId);
        var steps = alert.Steps.Select(step => step.Indicator).OfType<IndicatorKind>().ToList();
        Assert.Superset(
            new HashSet<IndicatorKind>
            {
                IndicatorKind.ManyPersonalFiles, IndicatorKind.ArchiveAfterRead, IndicatorKind.ArchiveHandover,
                IndicatorKind.UploadAfterRead,
            },
            steps.ToHashSet());
        Assert.NotEmpty(alert.Caveats);
        Assert.Contains(store.ReadBaseline(), entry => entry.Kind == BaselineKind.Start);
        Assert.Contains(store.ReadBaseline(), entry => entry.Kind == BaselineKind.Program);

        var line = Assert.Single(_log.Entries, entry => entry.Message.StartsWith("Warnung (", StringComparison.Ordinal));
        Assert.Equal(alert.Level == RiskLevel.Critical ? LogLevel.Critical : LogLevel.Error, line.Level);
        Assert.Contains(alert.Id.ToString(), line.Message, StringComparison.Ordinal);
        Assert.Contains("alerts", line.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Ip, line.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\", line.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("TestProgram", line.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Allowed_hash_suppresses_the_alert()
    {
        await using var inspector = new FileInspector();
        var hash = inspector.Inspect(UnsignedProgram).Sha256!;

        await RunChainAsync(new AnalysisOptions { AllowedSha256 = [hash.ToUpperInvariant()] });

        using var store = _environment.OpenStore();
        Assert.DoesNotContain(store.ReadAlerts(), alert => alert.Level >= RiskLevel.High);
    }

    [Fact]
    public async Task Baseline_survives_a_restart()
    {
        await RunChainAsync();
        BaselineEntry[] first;
        using (var store = _environment.OpenStore())
        {
            first = [.. store.ReadBaseline()];
        }

        _clock.Advance(TimeSpan.FromHours(2));
        await RunChainAsync();

        using var result = _environment.OpenStore();
        var start = Assert.Single(first, entry => entry.Kind == BaselineKind.Start);
        Assert.Equal(start, Assert.Single(result.ReadBaseline(), entry => entry.Kind == BaselineKind.Start));
        foreach (var program in first.Where(entry => entry.Kind == BaselineKind.Program))
        {
            var again = Assert.Single(
                result.ReadBaseline(), entry => (entry.Kind, entry.Program, entry.Target) == (program.Kind, program.Program, program.Target));
            Assert.Equal(program.FirstUtc, again.FirstUtc);
            Assert.True(again.LastUtc >= program.LastUtc);
        }
    }

    [Fact]
    public async Task Failing_analysis_records_a_gap_and_storage_continues()
    {
        await RunChainAsync(isExternal: _ => throw new InvalidOperationException(@"C:\geheim"));

        using var store = _environment.OpenStore();
        var gap = Assert.Single(store.ReadGaps(), gap => gap.Kind == GapKind.AnalysisFailed);
        Assert.Contains(nameof(InvalidOperationException), gap.Text.ToStorage(), StringComparison.Ordinal);
        Assert.DoesNotContain("geheim", gap.Text.ToStorage(), StringComparison.Ordinal);
        Assert.Equal(2, store.ReadProcesses().Count);
        // 25 Dokumente und das Archiv je Prozess.
        Assert.Equal(27, store.ReadFileActivity().Count(row => row.Key.Path.StartsWith(Documents, StringComparison.Ordinal) || row.Key.Path == Zip));
        Assert.NotEmpty(store.ReadConnections());
    }

    [Fact]
    public void Analyzer_is_rebuilt_at_most_once_a_minute()
    {
        var builds = 0;
        var broken = true;
        var analysis = Pipeline(isExternal: _ => broken ? throw new InvalidOperationException() : true, baseline: () =>
        {
            builds++;
            return [];
        });
        var connection = Connection(new ProcessKey(1, _clock.UtcNow), _clock.UtcNow);

        analysis.Observe(connection);
        // Der erste Neuaufbau folgt sofort.
        analysis.Observe(connection);
        Assert.Equal(2, builds);
        for (var i = 0; i < 10; i++)
        {
            analysis.Observe(connection);
        }

        Assert.Equal(2, builds);
        Assert.Equal(2, analysis.TakeFailures().Count);
        Assert.Empty(analysis.TakeFailures());

        _clock.Advance(TimeSpan.FromMinutes(1));
        broken = false;
        analysis.Observe(connection);
        Assert.Equal(3, builds);
        Assert.Empty(analysis.TakeFailures());
    }

    [Fact]
    public void Rebuilt_analyzer_knows_the_running_processes()
    {
        var broken = true;
        var analysis = Pipeline(isExternal: _ => broken ? throw new InvalidOperationException() : true);
        var process = new ProcessInfo
        {
            Key = new ProcessKey(1, _clock.UtcNow),
            ImagePath = @"C:\Users\a\tool.exe",
            Inspection = new FileInspection("H", SignatureStatus.NotSigned, null, null, true),
        };
        analysis.Running = () => [process];
        analysis.Observe(process);
        analysis.Observe(Connection(process.Key, _clock.UtcNow));
        broken = false;

        analysis.ObserveRegistry(
            process.Key, _clock.UtcNow, @"HKU\x\Software\Microsoft\Windows\CurrentVersion\Run", "x", RegistryCategory.Autostart,
            new RegistryCounters { SetValues = 1 }, AttributionQuality.Exact);

        var alert = Assert.Single(analysis.Evaluate(_clock.UtcNow).Alerts);
        Assert.Equal(process.ImagePath, alert.Program);
        Assert.Contains(alert.Steps, step => step.Indicator == IndicatorKind.UnfamiliarProgram);
    }

    [Fact]
    public void Failure_while_building_is_caught_and_retried_later()
    {
        var attempts = 0;
        var analysis = new AnalysisPipeline(
            () =>
            {
                attempts++;
                throw new IOException();
            },
            () => [],
            _clock,
            _log);

        var (alerts, baseline) = analysis.Evaluate(_clock.UtcNow);
        analysis.Evaluate(_clock.UtcNow);

        Assert.Empty(alerts);
        Assert.Empty(baseline);
        Assert.Equal(2, attempts);
        Assert.All(analysis.TakeFailures(), gap => Assert.Equal(GapKind.AnalysisFailed, gap.Kind));
    }

    [Fact]
    public void Slow_evaluation_is_logged_once_an_hour()
    {
        var analysis = Pipeline();
        _clock.Step = TimeSpan.FromMilliseconds(600);

        analysis.Evaluate(_clock.UtcNow);
        analysis.Evaluate(_clock.UtcNow);
        Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Warning);

        _clock.Advance(TimeSpan.FromHours(1));
        analysis.Evaluate(_clock.UtcNow);
        Assert.Equal(2, _log.Entries.Count(entry => entry.Level == LogLevel.Warning));
    }

    [Fact]
    public void Fast_evaluation_is_not_logged()
    {
        Pipeline().Evaluate(_clock.UtcNow);

        Assert.Empty(_log.Entries);
    }

    // Ein installiertes Programm greift nach einem Update auf Zugangsdaten zu: „mittel“ über den Vergleich je Programm.
    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public void Stored_level_is_not_logged_again_after_a_restart(bool stored, int logged)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Chat");
        var program = Path.Combine(folder, "chat.exe");
        var now = _clock.UtcNow;
        var before = now.AddDays(-40);
        BaselineEntry[] baseline = [new(BaselineKind.KnownProgram, program.ToLowerInvariant(), "", before, before)];
        Alert? saved = null;
        IReadOnlyList<Alert> Run()
        {
            var analysis = new AnalysisPipeline(
                () => AnalysisPipeline.CreateSettings(new AnalysisOptions(), new AnalysisSources()),
                () => baseline,
                _clock,
                _log,
                id => saved?.Id == id ? saved : null);
            var info = new ProcessInfo { Key = new ProcessKey(4711, now), ImagePath = program };
            analysis.Observe(info);
            analysis.ObserveFile(
                null, now, now, Path.Combine(folder, "chat.dll"), "", FileCategory.Other, new FileCounters { Writes = 1 },
                AttributionQuality.Unknown);
            analysis.ObserveFile(
                info.Key, now, now, @"C:\Users\a\AppData\Roaming\Microsoft\Credentials\ABC", "", FileCategory.Credential,
                new FileCounters { Reads = 1 }, AttributionQuality.Exact);
            return analysis.Evaluate(now).Alerts;
        }

        var first = Assert.Single(Run());
        Assert.Equal(RiskLevel.Medium, first.Level);
        saved = stored ? first : null;
        var earlier = _log.Entries.Count(entry => entry.Level == LogLevel.Warning);

        Run();

        Assert.Equal(1, earlier);
        Assert.Equal(logged, _log.Entries.Count(entry => entry.Level == LogLevel.Warning) - earlier);
    }

    [Theory]
    [InlineData("--OpenSentinel:Analysis:AllowedSha256:0=abc")]
    [InlineData("--OpenSentinel:Analysis:AllowedSha256:0=zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    [InlineData("--OpenSentinel:Analysis:Enable=false")]
    public async Task Invalid_analysis_settings_prevent_the_start(string argument)
    {
        using var host = _environment.BuildHost(argument);

        var exception = await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync(Token));
        Assert.Contains("Analysis", exception.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--OpenSentinel:Analysis:Enabled=false", "ausgeschaltet")]
    [InlineData("--OpenSentinel:Analysis:AllowedSha256:0=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "1 Programme")]
    public async Task Weakened_analysis_is_logged_at_start(string argument, string expected)
    {
        using var host = ServiceHost.Build(
            [$"--OpenSentinel:Storage:DataDirectory={_environment.DataDirectory}", argument],
            services => services
                .AddSingleton(_environment.SessionNames)
                .AddSingleton<ILoggerProvider>(_log));
        // Ohne Rechte überwacht nichts, die Hinweise erscheinen trotzdem.
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Würde die Überwachung starten.");

        await host.StartAsync(Token);
        await host.StopAsync(Token);

        Assert.Contains(_log.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains(expected, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Option_for_signed_programs_reaches_settings_and_snapshot(bool value)
    {
        var options = new AnalysisOptions { ReportSignedSystemProfiling = value };

        var settings = AnalysisPipeline.CreateSettings(options, new AnalysisSources());
        var snapshot = ConfigurationSnapshot.Create(new StorageOptions(), new PacketCaptureOptions(), options, new InterfaceOptions());

        Assert.Equal(value, settings.ReportSignedSystemProfiling);
        Assert.Equal(value ? "true" : "false", snapshot["OpenSentinel:Analysis:ReportSignedSystemProfiling"]);
    }

    [Fact]
    public async Task Option_for_signed_programs_is_accepted_at_start()
    {
        using var host = _environment.BuildHost("--OpenSentinel:Analysis:ReportSignedSystemProfiling=true");
        // Ohne Rechte überwacht nichts.
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Würde die Überwachung starten.");

        await host.StartAsync(Token);
        await host.StopAsync(Token);

        Assert.True(host.Services.GetRequiredService<IOptions<AnalysisOptions>>().Value.ReportSignedSystemProfiling);
    }

    [Fact]
    public async Task Alerts_command_prints_the_stored_alerts()
    {
        await RunChainAsync();

        var (code, output, _) = await AlertsAsync(_environment.DataDirectory);

        Assert.Equal(0, code);
        using var store = _environment.OpenStore();
        var alert = Assert.Single(store.ReadAlerts());
        Assert.Contains($"Kennung: {alert.Id}", output, StringComparison.Ordinal);
        Assert.Contains("Begründung:", output, StringComparison.Ordinal);
        Assert.Contains("Einschränkungen:", output, StringComparison.Ordinal);
        Assert.Contains(Ip, output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Alerts_command_prints_in_the_chosen_language()
    {
        await RunChainAsync();

        var (code, output, _) = await AlertsAsync(_environment.DataDirectory, "--language", "en");
        var (_, joined, _) = await AlertsAsync(_environment.DataDirectory, "--language=en");

        Assert.Equal(0, code);
        Assert.Equal(output, joined);
        Assert.Contains("ID: ", output, StringComparison.Ordinal);
        Assert.Contains("Reason: ", output, StringComparison.Ordinal);
        Assert.Contains("Limitations:", output, StringComparison.Ordinal);
        Assert.DoesNotContain("Begründung", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--language=fr")]
    [InlineData("--language")]
    public async Task Alerts_command_rejects_an_unknown_language(string argument)
    {
        var (code, output, error) = await AlertsAsync(_environment.DataDirectory, argument);

        Assert.Equal((1, ""), (code, output));
        Assert.Contains("Unbekannte Sprache", error, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_environment.DataDirectory));
    }

    [Fact]
    public async Task Alerts_command_without_database_creates_nothing()
    {
        var (code, output, _) = await AlertsAsync(_environment.DataDirectory);

        Assert.Equal((0, "Keine Daten vorhanden."), (code, output.Trim()));
        Assert.False(Directory.Exists(_environment.DataDirectory));
    }

    [Fact]
    public async Task Alerts_command_reports_missing_rights()
    {
        var directory = Directory.CreateDirectory(_environment.DataDirectory);
        var rule = new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!, FileSystemRights.ListDirectory, AccessControlType.Deny);
        var security = directory.GetAccessControl();
        security.AddAccessRule(rule);
        directory.SetAccessControl(security);
        try
        {
            var (code, _, error) = await AlertsAsync(_environment.DataDirectory);

            Assert.Equal(1, code);
            Assert.Contains("Administrator", error, StringComparison.Ordinal);
        }
        finally
        {
            security.RemoveAccessRule(rule);
            directory.SetAccessControl(security);
        }
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(5, false)]
    public async Task Wmi_queries_need_the_matching_start_time(int offsetSeconds, bool attributed)
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        using var store = _environment.OpenStore();
        var analysis = Pipeline(baseline: store.ReadBaseline);
        await using var inspector = new FileInspector(imageMatches: (_, _) => true);
        var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, _log, analysis);
        var now = _clock.UtcNow.AddSeconds(1);
        recorder.Handle(new ProcessStarted(now, 10, null, now, 1, null, 1, false, UnsignedProgram, false), now);
        var watch = Stopwatch.StartNew();
        while (inspector.Results.Count < 1)
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die Programmprüfung dauert zu lange.");
            await Task.Delay(20, Token);
        }

        foreach (var name in new[] { "Win32_Processor", "Win32_Tpm", "Win32_UserAccount", "Win32_NetworkAdapter" })
        {
            recorder.Handle(new WmiAccess(10, now.AddSeconds(offsetSeconds), now.AddSeconds(2), name));
        }

        recorder.Complete(now.AddSeconds(10));

        Assert.Equal(attributed, store.ReadAlerts().Any(alert =>
            alert.Steps.Any(step => step.Indicator == IndicatorKind.SystemProfiling)));
    }

    [Fact]
    public async Task Alerts_command_reports_a_damaged_database()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        var content = Enumerable.Repeat((byte)7, 8192).ToArray();
        var database = Path.Combine(_environment.DataDirectory, ProcessStore.FileName);
        await File.WriteAllBytesAsync(database, content, Token);

        var (code, _, error) = await AlertsAsync(_environment.DataDirectory);

        Assert.Equal(1, code);
        Assert.Contains("kann nicht gelesen werden", error, StringComparison.Ordinal);
        Assert.Equal(content, await File.ReadAllBytesAsync(database, Token));
    }

    [Fact]
    public async Task Alerts_command_rejects_an_invalid_configuration()
    {
        var (code, _, error) = await AlertsAsync(_environment.DataDirectory, "--OpenSentinel:Storage:RetentionDays=0");

        Assert.Equal(1, code);
        Assert.Contains("RetentionDays", error, StringComparison.Ordinal);
    }

    private static async Task<(int Code, string Output, string Error)> AlertsAsync(string directory, params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo(
            TestEnvironment.ServiceProgram,
            ["alerts", $"--OpenSentinel:Storage:DataDirectory={directory}", .. arguments])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            StandardErrorEncoding = System.Text.Encoding.UTF8,
        })!;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            return (process.ExitCode, await output, await error);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }
        }
    }

    private AnalysisPipeline Pipeline(
        AnalysisOptions? options = null,
        Func<string, bool>? isExternal = null,
        Func<IReadOnlyList<BaselineEntry>>? baseline = null) => new(
            () => AnalysisPipeline.CreateSettings(options ?? new AnalysisOptions(), new AnalysisSources(isExternal)),
            baseline ?? (() => []),
            _clock,
            _log);

    private static NetworkConnection Connection(ProcessKey process, DateTime time) => new(
        process.ProcessId, process.CreatedUtc, time, NetworkProtocol.Tcp, "192.168.1.2", 50_000, Ip, 443, AttributionQuality.Exact,
        ConnectionDirection.Outbound, time, time, null, false, 100_000, 0, 1, 0, null);

    // Ein Prozess liest 25 Dokumente und packt sie, sein Kind liest das Archiv und sendet es.
    private async Task RunChainAsync(AnalysisOptions? options = null, Func<string, bool>? isExternal = null)
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        // Nach dem Aufbau der Analyse, sonst gelten die Prozesse nicht als neu.
        using var store = _environment.OpenStore();
        var analysis = Pipeline(options, isExternal, store.ReadBaseline);
        await using var inspector = new FileInspector(imageMatches: (_, _) => true);
        var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, _log, analysis);
        var now = _clock.UtcNow.AddSeconds(1);

        foreach (var (pid, parent) in new[] { (10, 1), (11, 10) })
        {
            recorder.Handle(new ProcessStarted(now, pid, null, now.AddMilliseconds(pid), parent, null, 1, false, UnsignedProgram, false), now);
        }

        // Die Prüfung läuft im Hintergrund.
        var watch = Stopwatch.StartNew();
        while (inspector.Results.Count < 2)
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die Programmprüfung dauert zu lange.");
            await Task.Delay(20, Token);
        }

        for (var i = 0; i < 25; i++)
        {
            Access(recorder, 10, now.AddSeconds(2), $@"{Documents}\datei{i}.docx", new FileCounters { Reads = 1, BytesRead = 1000 });
        }

        Access(recorder, 10, now.AddSeconds(3), Zip, new FileCounters { Creates = 1, Writes = 1, BytesWritten = 20_000 });
        Access(recorder, 11, now.AddSeconds(4), Zip, new FileCounters { Reads = 1, BytesRead = 20_000 });
        recorder.Handle(Connection(new ProcessKey(11, now.AddMilliseconds(11)), now.AddSeconds(5)) with { BytesSent = 20_000 });
        recorder.Complete(now.AddSeconds(10));
    }

    private static void Access(ProcessRecorder recorder, int processId, DateTime time, string path, FileCounters counters) =>
        recorder.Handle(new FileAccessRecord(processId, time, time, path, "", counters, AttributionQuality.Exact));

    // Zeit, die nur der Test weiterstellt; Step ist die Dauer, die jede Zeitmessung ergibt.
    private sealed class Clock : TimeProvider
    {
        private long _ticks;

        public DateTime UtcNow { get; private set; } = DateTime.UtcNow;

        public TimeSpan Step { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => _ticks += Step.Ticks;

        public override DateTimeOffset GetUtcNow() => UtcNow;

        public void Advance(TimeSpan by)
        {
            UtcNow += by;
            _ticks += by.Ticks;
        }
    }
}
