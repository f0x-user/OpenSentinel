using System.Security;
using Microsoft.Extensions.Options;
using Microsoft.Win32;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Network.Capture;

namespace OpenSentinel.Service;

/// <summary>Woher mitgeschnitten wird; in Tests austauschbar. Ohne Angaben alle Adapter außer Loopback.</summary>
internal sealed record PacketCaptureSources(IReadOnlyCollection<string>? Adapters = null, string? NpcapDirectory = null);

/// <summary>
/// Optionaler Paketmitschnitt. Läuft nur mit Administratorrechten und wenn er eingeschaltet ist. Fehlt
/// Npcap, bleibt es bei einer Warnung; alles andere läuft weiter.
/// </summary>
internal sealed class PacketMonitor(
    ActivityBuffer buffer,
    IOptions<PacketCaptureOptions> options,
    PacketCaptureSources sources,
    ILogger<PacketMonitor> logger) : BackgroundService
{
    private const string NpcapParameters = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap\Parameters";
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan FlowInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan CounterInterval = TimeSpan.FromSeconds(5);
    // Im Alltag häufig und ohne Verlust in den Flüssen: selten melden, sonst füllt es das Ereignisprotokoll.
    private static readonly TimeSpan SuppressedInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan AdapterInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);

    private readonly HashSet<LocalText> _openFailures = [];
    private long _full;

    private static DateTime Now => DateTime.UtcNow;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!Environment.IsPrivilegedProcess || !options.Value.Enabled)
        {
            return;
        }

        await ((Task)buffer.Ready.Task).WaitAsync(stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (stoppingToken.IsCancellationRequested || !await buffer.Ready.Task.ConfigureAwait(false))
        {
            return;
        }

        await CaptureAsync(stoppingToken).ConfigureAwait(false);
    }

    /// <summary>Schneidet bis zum Abbruch mit und startet nach Ausfällen neu.</summary>
    internal async Task CaptureAsync(CancellationToken stoppingToken)
    {
        var delay = TimeSpan.FromSeconds(1);
        DateTime? gapStart = null;
        var gapReason = LocalText.Empty;
        var accessChecked = false;

        while (!stoppingToken.IsCancellationRequested)
        {
            buffer.Running[GapSource.Packets] = false;
            using var capture = new PacketCapture(Forward, sources.Adapters, sources.NpcapDirectory);
            var requested = Now;
            LocalText? problem = null;
            try
            {
                var start = capture.Start();
                if (start == CaptureStart.NpcapMissing)
                {
                    PacketLog.NpcapMissing(logger);
                    break;
                }

                ReportOpenFailures(capture);
                if (start == CaptureStart.NoAdapter)
                {
                    problem = LocalText.Of("gap.noAdapter");
                }
            }
            // SharpPcap und Npcap melden Fehler mit verschiedenen Ausnahmetypen; jeder führt zu einem neuen Versuch.
            catch (Exception exception)
            {
                problem = LocalText.Literal(exception.Message);
            }

            if (problem is not null)
            {
                PacketLog.StartFailed(logger, problem.Render(Texts.German), delay.TotalSeconds);
                if (gapStart is null)
                {
                    gapStart = requested;
                    gapReason = problem;
                }

                await WaitAsync(delay, stoppingToken).ConfigureAwait(false);
                delay = Next(delay);
                continue;
            }

            if (gapStart is { } outageStart)
            {
                AddGap(new MonitoringGap(outageStart, GapKind.SessionEnded, 1, gapReason, Now, GapSource.Packets));
                gapStart = null;
            }

            buffer.Running[GapSource.Packets] = true;
            PacketLog.Started(logger, capture.AdapterCount);
            if (!accessChecked)
            {
                accessChecked = true;
                CheckAccess();
            }

            var failure = await RunAsync(capture, stoppingToken).ConfigureAwait(false);
            buffer.Running[GapSource.Packets] = false;
            var ending = failure?.Render(Texts.German) ?? "Der Dienst wird beendet.";
            PacketLog.Stopped(logger, ending);

            if (failure is not null && !stoppingToken.IsCancellationRequested)
            {
                // Lief der Mitschnitt länger stabil, beginnt die Wartezeit wieder klein.
                if (Now - requested >= MaxDelay)
                {
                    delay = TimeSpan.FromSeconds(1);
                }

                gapStart = Now;
                gapReason = failure;
                await WaitAsync(delay, stoppingToken).ConfigureAwait(false);
                delay = Next(delay);
            }
        }

        if (gapStart is { } open)
        {
            AddGap(new MonitoringGap(open, GapKind.SessionEnded, 1, gapReason, Now, GapSource.Packets));
        }
    }

    /// <summary>Nur der Wert 1 beschränkt Npcap auf Administratoren.</summary>
    internal static bool IsRestricted(object? adminOnly) => adminOnly is 1;

    // Liest nur; an der Einstellung wird nie etwas geändert.
    private void CheckAccess()
    {
        object? value = null;
        try
        {
            value = Registry.GetValue(NpcapParameters, "AdminOnly", null);
        }
        catch (Exception exception) when (exception is SecurityException or IOException or UnauthorizedAccessException)
        {
            // Unbekannt zählt wie nicht beschränkt.
        }

        if (!IsRestricted(value))
        {
            PacketLog.NotRestricted(logger);
        }
    }

    /// <returns>Grund des Ausfalls oder <see langword="null"/> beim regulären Ende.</returns>
    private async Task<LocalText?> RunAsync(PacketCapture capture, CancellationToken stoppingToken)
    {
        var reported = default(CaptureCounters);
        var nextFlows = Now + FlowInterval;
        var nextCounters = Now + CounterInterval;
        var suppressed = 0L;
        var suppressedSince = Now;
        var nextAdapters = Now + AdapterInterval;
        LocalText? failure = null;

        while (!stoppingToken.IsCancellationRequested && (failure = capture.Failure) is null)
        {
            await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
            if (Now >= nextFlows)
            {
                ForwardFlows(capture);
                nextFlows = Now + FlowInterval;
            }

            if (Now >= nextCounters)
            {
                reported = Report(capture, reported);
                nextCounters = Now + CounterInterval;
            }

            if (Now - suppressedSince >= SuppressedInterval)
            {
                ReportSuppressed();
            }

            if (Now >= nextAdapters)
            {
                try
                {
                    capture.Refresh();
                    ReportOpenFailures(capture);
                }
                catch (Exception exception)
                {
                    failure = LocalText.Literal(exception.Message);
                    break;
                }

                nextAdapters = Now + AdapterInterval;
            }
        }

        capture.Stop();
        ForwardFlows(capture);
        Report(capture, reported);
        ReportSuppressed();
        return failure;

        void ReportSuppressed()
        {
            var count = capture.ReadCounters().Suppressed;
            if (count > suppressed)
            {
                AddGap(new MonitoringGap(
                    suppressedSince,
                    GapKind.EventsDropped,
                    count - suppressed,
                    LocalText.Of("gap.packetsSuppressed", LocalText.Literal($"{PacketPipeline.MaxPacketsPerSecond}")),
                    Now,
                    GapSource.Packets));
            }

            (suppressed, suppressedSince) = (count, Now);
        }
    }

    // Aus den Lesethreads.
    private void Forward(PacketRecord packet)
    {
        if (!buffer.Packets.Writer.TryWrite(packet))
        {
            Interlocked.Increment(ref _full);
        }
    }

    private void ForwardFlows(PacketCapture capture)
    {
        foreach (var flow in capture.TakeFlows())
        {
            if (!buffer.PacketFlows.Writer.TryWrite(flow))
            {
                Interlocked.Increment(ref _full);
            }
        }
    }

    private CaptureCounters Report(PacketCapture capture, CaptureCounters previous)
    {
        var current = capture.ReadCounters();
        Add(GapKind.EventsLost, current.Dropped - previous.Dropped, LocalText.Of("gap.packetsDropped"));
        Add(GapKind.ReadError, current.ReadErrors - previous.ReadErrors, LocalText.Of("gap.packetsUnreadable"));
        Add(GapKind.EventsDropped, Interlocked.Exchange(ref _full, 0), LocalText.Of("gap.bufferFull"));
        return current;

        void Add(GapKind kind, long count, LocalText text)
        {
            if (count > 0)
            {
                AddGap(new MonitoringGap(Now, kind, count, text, Source: GapSource.Packets));
            }
        }
    }

    // Je Adapter nur einmal, sonst alle 30 s dieselbe Meldung.
    private void ReportOpenFailures(PacketCapture capture)
    {
        foreach (var failure in capture.OpenFailures)
        {
            if (_openFailures.Add(failure))
            {
                PacketLog.AdapterFailed(logger, failure.Render(Texts.German));
                AddGap(new MonitoringGap(
                    Now, GapKind.SessionEnded, 1, LocalText.Of("gap.adapterFailed", failure), Source: GapSource.Packets));
            }
        }
    }

    private void AddGap(MonitoringGap gap) => buffer.Gaps.Writer.TryWrite(gap);

    private static TimeSpan Next(TimeSpan delay) => delay * 2 < MaxDelay ? delay * 2 : MaxDelay;

    private static async Task WaitAsync(TimeSpan delay, CancellationToken token) =>
        await Task.Delay(delay, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
}
