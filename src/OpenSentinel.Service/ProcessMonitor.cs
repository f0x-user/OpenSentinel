using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Prozessüberwachung: hält die ETW-Sitzungen am Laufen und reicht die Ereignisse weiter.</summary>
internal sealed class ProcessMonitor(
    IOptions<StorageOptions> options,
    TraceSessionNames sessionNames,
    ILogger<ProcessMonitor> logger,
    ISignatureVerifier? verifier = null) : BackgroundService
{
    private const int MaxEventsPerRound = 5000;
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan CounterInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);

    private static DateTime Now => DateTime.UtcNow;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Ohne Rechte weder Überwachung noch Datenordner; den Hinweis gibt der SentinelWorker aus.
        if (!Environment.IsPrivilegedProcess)
        {
            return;
        }

        ProcessStore store;
        try
        {
            var directory = DataDirectory.Prepare(options.Value.DataDirectory);
            store = new ProcessStore(directory, options.Value, TimeProvider.System);
        }
        catch (Exception exception) when (exception is StorageException or IOException or UnauthorizedAccessException)
        {
            ServiceLog.StorageUnavailable(logger, exception.Message);
            return;
        }

        using (store)
        {
            var inspector = new FileInspector(verifier);
            await using (inspector.ConfigureAwait(false))
            {
                var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, logger);
                await MonitorAsync(recorder, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    private async Task MonitorAsync(ProcessRecorder recorder, CancellationToken stoppingToken)
    {
        var delay = TimeSpan.FromSeconds(1);
        DateTime? gapStart = null;
        var gapReason = "";

        while (!stoppingToken.IsCancellationRequested)
        {
            using var session = new ProcessTraceSession(sessionNames);
            var requested = Now;
            try
            {
                session.Start();
            }
            // TraceEvent meldet Startfehler mit unterschiedlichen Ausnahmetypen; jeder führt zu einem neuen Versuch.
            catch (Exception exception)
            {
                ServiceLog.SessionStartFailed(logger, exception.Message, delay.TotalSeconds);
                if (gapStart is null)
                {
                    gapStart = requested;
                    gapReason = exception.Message;
                }

                await WaitAsync(delay, stoppingToken).ConfigureAwait(false);
                delay = Next(delay);
                continue;
            }

            if (gapStart is { } start)
            {
                recorder.AddGap(new MonitoringGap(start, GapKind.SessionEnded, 1, gapReason, Now));
                ServiceLog.SessionRestarted(logger);
                gapStart = null;
            }

            if (session.CommandLineError is { } error)
            {
                ServiceLog.CommandLinesUnavailable(logger, error);
                recorder.AddGap(new MonitoringGap(requested, GapKind.CommandLinesUnavailable, 1, error));
            }

            recorder.BeginRundown(requested);
            var previous = await PumpAsync(session, recorder, stoppingToken).ConfigureAwait(false);

            // Beim Anhalten werden gepufferte Ereignisse noch zugestellt und anschließend verarbeitet.
            previous = ReportCounters(session, recorder, previous);
            session.Stop();
            while (session.Events.TryRead(out var processEvent))
            {
                recorder.Handle(processEvent, Now);
            }

            ReportCounters(session, recorder, previous);
            recorder.Tick(Now);
            recorder.Flush();

            if (!stoppingToken.IsCancellationRequested && session.Ended.IsCompleted)
            {
                // Lief die Sitzung länger stabil, beginnt die Wartezeit wieder klein.
                if (Now - requested >= MaxDelay)
                {
                    delay = TimeSpan.FromSeconds(1);
                }

                gapStart = Now;
                gapReason = await session.Ended.ConfigureAwait(false);
                ServiceLog.SessionEnded(logger, gapReason, delay.TotalSeconds);
                await WaitAsync(delay, stoppingToken).ConfigureAwait(false);
                delay = Next(delay);
            }
        }

        if (gapStart is { } open)
        {
            recorder.AddGap(new MonitoringGap(open, GapKind.SessionEnded, 1, gapReason, Now));
            recorder.Flush();
        }
    }

    private static async Task<TraceCounters> PumpAsync(ProcessTraceSession session, ProcessRecorder recorder, CancellationToken stoppingToken)
    {
        var counters = default(TraceCounters);
        var nextCounters = Now + CounterInterval;

        while (!stoppingToken.IsCancellationRequested && !session.Ended.IsCompleted)
        {
            var handled = 0;
            while (handled < MaxEventsPerRound && session.Events.TryRead(out var processEvent))
            {
                recorder.Handle(processEvent, Now);
                handled++;
            }

            if (Now >= nextCounters)
            {
                counters = ReportCounters(session, recorder, counters);
                nextCounters = Now + CounterInterval;
            }

            if (handled < MaxEventsPerRound)
            {
                recorder.Tick(Now);
                await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
            }
            else
            {
                recorder.Flush();
            }
        }

        return counters;
    }

    private static TraceCounters ReportCounters(ProcessTraceSession session, ProcessRecorder recorder, TraceCounters previous)
    {
        var current = session.ReadCounters();
        Report(GapKind.EventsLost, current.EventsLost - previous.EventsLost, "ETW hat Ereignisse verworfen.");
        Report(GapKind.EventsDropped, current.Dropped - previous.Dropped, "Der interne Puffer war voll.");
        Report(GapKind.ReadError, current.ReadErrors - previous.ReadErrors, "Ereignisse konnten nicht gelesen werden.");
        return current;

        void Report(GapKind kind, long count, string text)
        {
            if (count > 0)
            {
                recorder.AddGap(new MonitoringGap(Now, kind, count, text));
            }
        }
    }

    private static TimeSpan Next(TimeSpan delay) => delay * 2 < MaxDelay ? delay * 2 : MaxDelay;

    // Ein Abbruch beendet nur das Warten; die Schleifen prüfen ihn selbst und schreiben danach die Restdaten.
    private static async Task WaitAsync(TimeSpan delay, CancellationToken token) =>
        await Task.Delay(delay, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
}
