using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;

namespace OpenSentinel.Service;

/// <summary>
/// Hält eine Aktivitätssitzung am Laufen: Start, Bestand, Zähler, Neustart mit wachsender Wartezeit.
/// Unabhängig von der Prozessüberwachung und voneinander.
/// </summary>
internal abstract class ActivityMonitor(ActivityBuffer buffer, GapSource source, ILogger logger) : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan CounterInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);

    private long _dropped;

    private static DateTime Now => DateTime.UtcNow;

    /// <summary>Neue Sitzung samt Zustand für einen Lauf.</summary>
    protected abstract Pipeline CreatePipeline();

    /// <summary>Schreibt in den Puffer und zählt, was nicht mehr hineinpasst.</summary>
    protected void Forward<T>(System.Threading.Channels.ChannelWriter<T> writer, T record)
    {
        if (!writer.TryWrite(record))
        {
            Interlocked.Increment(ref _dropped);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            return;
        }

        await ((Task)buffer.Ready.Task).WaitAsync(stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (stoppingToken.IsCancellationRequested || !await buffer.Ready.Task.ConfigureAwait(false))
        {
            return;
        }

        var delay = TimeSpan.FromSeconds(1);
        DateTime? gapStart = null;
        var gapReason = "";

        while (!stoppingToken.IsCancellationRequested)
        {
            var pipeline = CreatePipeline();
            using var session = pipeline.Session;
            var requested = Now;
            try
            {
                session.Start();
            }
            // TraceEvent meldet Startfehler mit unterschiedlichen Ausnahmetypen; jeder führt zu einem neuen Versuch.
            catch (Exception exception)
            {
                ServiceLog.ActivitySessionStartFailed(logger, source, exception.Message, delay.TotalSeconds);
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
                AddGap(new MonitoringGap(start, GapKind.SessionEnded, 1, gapReason, Now, source));
                gapStart = null;
            }

            ServiceLog.ActivityMonitoringStarted(logger, source);
            LoadInventory(pipeline, requested);

            var counters = default(TraceCounters);
            var evicted = 0L;
            var nextCounters = Now + CounterInterval;
            while (!stoppingToken.IsCancellationRequested && !session.Ended.IsCompleted)
            {
                await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
                pipeline.Tick(Now);
                if (Now >= nextCounters)
                {
                    (counters, evicted) = Report(pipeline, counters, evicted);
                    nextCounters = Now + CounterInterval;
                }
            }

            (counters, evicted) = Report(pipeline, counters, evicted);
            session.Stop();
            pipeline.Flush();
            Report(pipeline, counters, evicted);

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
            AddGap(new MonitoringGap(open, GapKind.SessionEnded, 1, gapReason, Now, source));
        }
    }

    private void LoadInventory(Pipeline pipeline, DateTime requested)
    {
        try
        {
            var lost = pipeline.LoadInventory();
            if (lost > 0)
            {
                AddGap(new MonitoringGap(requested, GapKind.InventoryUnavailable, lost, "Der Bestand ist unvollständig.", Source: source));
            }
        }
        // Ohne Bestand läuft die Überwachung weiter; Pfade von vorher Geöffnetem bleiben unbekannt.
        catch (Exception exception)
        {
            AddGap(new MonitoringGap(
                requested,
                GapKind.InventoryUnavailable,
                1,
                $"Bestand nicht verfügbar, Pfade von vorher Geöffnetem fehlen: {exception.Message}",
                Source: source));
        }
    }

    private (TraceCounters Counters, long Evicted) Report(Pipeline pipeline, TraceCounters previous, long previousEvicted)
    {
        var current = pipeline.Session.ReadCounters();
        var evicted = pipeline.Evicted();
        Add(GapKind.EventsLost, current.EventsLost - previous.EventsLost, "ETW hat Ereignisse verworfen.");
        Add(GapKind.EventsDropped, Interlocked.Exchange(ref _dropped, 0), "Der interne Puffer war voll.");
        Add(GapKind.ReadError, current.ReadErrors - previous.ReadErrors, "Ereignisse konnten nicht gelesen werden.");
        Add(GapKind.StateEvicted, evicted - previousEvicted, "Zu viele offene Vorgänge, Angaben wurden verdrängt.");
        return (current, evicted);

        void Add(GapKind kind, long count, string text)
        {
            if (count > 0)
            {
                AddGap(new MonitoringGap(Now, kind, count, text, Source: source));
            }
        }
    }

    private void AddGap(MonitoringGap gap) => buffer.Gaps.Writer.TryWrite(gap);

    private static TimeSpan Next(TimeSpan delay) => delay * 2 < MaxDelay ? delay * 2 : MaxDelay;

    private static async Task WaitAsync(TimeSpan delay, CancellationToken token) =>
        await Task.Delay(delay, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

    /// <summary>
    /// Ein Lauf einer Sitzung. <see cref="Tick"/>, <see cref="Flush"/> und <see cref="Evicted"/> sperren gegen
    /// den Verarbeitungsthread der Sitzung. <see cref="LoadInventory"/> liefert die Zahl verlorener Einträge.
    /// </summary>
    protected sealed record Pipeline(
        TraceSessionBase Session, Func<long> LoadInventory, Action<DateTime> Tick, Action Flush, Func<long> Evicted);
}
