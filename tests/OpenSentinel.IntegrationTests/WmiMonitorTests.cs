using System.Diagnostics;
using System.Globalization;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.ETW;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

public class WmiSelectTests
{
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private static WmiAccess? Select(string operation) => WmiMonitor.Select(new WmiOperation(7, Time, Time, operation, true));

    [Fact]
    public void Only_the_class_name_is_passed_on()
    {
        var access = Select(@"Start IWbemServices::ExecQuery - root\cimv2 : select * from Win32_BIOS where SerialNumber='geheim'");

        Assert.Equal(new WmiAccess(7, Time, Time, "Win32_BIOS"), access);
    }

    [Fact]
    public void Other_classes_are_dropped() =>
        Assert.Null(Select(@"Start IWbemServices::ExecQuery - root\cimv2 : select * from Win32_Process"));
}

/// <summary>Echte WMI-Sitzung; die Abfrage stellt ein eigener PowerShell-Prozess.</summary>
[Collection("ETW")]
public sealed class WmiEtwTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public void Dispose() => _environment.Dispose();

    [Fact]
    public async Task Query_arrives_with_process_id_and_start_time()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        var buffer = new ActivityBuffer();
        buffer.Ready.SetResult(true);
        using var monitor = new WmiMonitor(
            buffer, _environment.SessionNames, Options.Create(new AnalysisOptions()), NullLogger<WmiMonitor>.Instance);
        await monitor.StartAsync(Token);
        var watch = Stopwatch.StartNew();
        while (!TraceEventSession.GetActiveSessionNames().Contains(_environment.SessionNames.WmiSession))
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), "Die ETW-Sitzung läuft nicht.");
            await Task.Delay(100, Token);
        }

        // Die Sitzung ist sichtbar, bevor der Anbieter sicher liefert.
        await Task.Delay(TimeSpan.FromSeconds(1), Token);

        using var program = Process.Start(new ProcessStartInfo(
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            [
                "-NoProfile", "-NonInteractive", "-Command",
                "Get-CimInstance Win32_Processor | Out-Null; [Console]::ReadLine() | Out-Null",
            ])
        {
            RedirectStandardInput = true,
        })!;
        try
        {
            var created = program.StartTime.ToUniversalTime();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));

            var access = await buffer.Wmi.Reader.ReadAsync(timeout.Token);
            while (access.ProcessId != program.Id || access.ClassName != "Win32_Processor")
            {
                access = await buffer.Wmi.Reader.ReadAsync(timeout.Token);
            }

            TestContext.Current.TestOutputHelper?.WriteLine(
                (access.ProcessCreatedUtc - created).Ticks.ToString(CultureInfo.InvariantCulture));
            Assert.True((access.ProcessCreatedUtc - created).Duration() <= Processes.ProcessTracker.CommandLineTolerance);
        }
        finally
        {
            await monitor.StopAsync(Token);
            program.Kill();
            await program.WaitForExitAsync(CancellationToken.None);
        }
    }
}
