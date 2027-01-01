using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.ETW;

namespace OpenSentinel.Service;

/// <summary>
/// Hält eine Aktivitätssitzung am Laufen: Start, Bestand, Zähler, Neustart mit wachsender Wartezeit.
/// Unabhängig von der Prozessüberwachung und voneinander.
/// </summary>
internal abstract class ActivityMonitor(ActivityBuffer buffer, GapSource source, ILogger logger) : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private const long CounterInterval = 5000;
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

    /// <summary>Für ausgeschaltete Überwachungen: Nach einem harten Abbruch liefe ihre Sitzung sonst unbemerkt weiter.</summary>
    protected async Task StopLeftoverAsync(string sessionName, CancellationToken stoppingToken)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            return;
        }

        // Erst wenn feststeht, dass kein zweiter Dienst mit denselben Daten läuft.
        await ((Task)buffer.Ready.Task).WaitAsync(stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (!stoppingToken.IsCancellationRequested && await buffer.Ready.Task.ConfigureAwait(false))
        {
            TraceSessionBase.StopLeftover(sessionName);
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
        var gapReason = LocalText.Empty;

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
                buffer.Running[source] = false;
                ServiceLog.ActivitySessionStartFailed(logger, source, exception.Message, delay.TotalSeconds);
                if (gapStart is null)
                {
                    gapStart = requested;
                    gapReason = LocalText.Literal(exception.Message);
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

            buffer.Running[source] = true;
            ServiceLog.ActivityMonitoringStarted(logger, source);
            LoadInventory(pipeline, requested);

            var reported = default(Reported);
            var nextCounters = Environment.TickCount64 + CounterInterval;
            while (!stoppingToken.IsCancellationRequested && !session.Ended.IsCompleted)
            {
                await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
                pipeline.Tick(Now);
                if (Environment.TickCount64 >= nextCounters)
                {
                    reported = Report(pipeline, reported);
                    nextCounters = Environment.TickCount64 + CounterInterval;
                }
            }

            buffer.Running[source] = false;
            reported = Report(pipeline, reported);
            session.Stop();
            pipeline.Flush();
            Report(pipeline, reported);

            if (!stoppingToken.IsCancellationRequested && session.Ended.IsCompleted)
            {
                // Lief die Sitzung länger stabil, beginnt die Wartezeit wieder klein.
                if (Now - requested >= MaxDelay)
                {
                    delay = TimeSpan.FromSeconds(1);
                }

                gapStart = Now;
                gapReason = await session.Ended.ConfigureAwait(false);
                ServiceLog.SessionEnded(logger, gapReason.Render(Texts.German), delay.TotalSeconds);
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
                AddGap(new MonitoringGap(requested, GapKind.InventoryUnavailable, lost, LocalText.Of("gap.inventoryIncomplete"), Source: source));
            }
        }
        // Ohne Bestand läuft die Überwachung weiter; Pfade von vorher Geöffnetem bleiben unbekannt.
        catch (Exception exception)
        {
            AddGap(new MonitoringGap(
                requested,
                GapKind.InventoryUnavailable,
                1,
                LocalText.Of(
                    "gap.inventoryFailed",
                    exception is TimeoutException ? LocalText.Of("gap.inventoryTimeout") : LocalText.Literal(exception.Message)),
                Source: source));
        }
    }

    private Reported Report(Pipeline pipeline, Reported previous)
    {
        var current = pipeline.Session.ReadCounters();
        var evicted = pipeline.Evicted();
        var untrusted = pipeline.Untrusted?.Invoke() ?? 0;
        Add(GapKind.EventsLost, current.EventsLost - previous.Counters.EventsLost, LocalText.Of("gap.eventsLost"));
        Add(GapKind.EventsDropped, Interlocked.Exchange(ref _dropped, 0), LocalText.Of("gap.bufferFull"));
        Add(GapKind.ReadError, current.ReadErrors - previous.Counters.ReadErrors, LocalText.Of("gap.eventsUnreadable"));
        Add(GapKind.StateEvicted, evicted - previous.Evicted, LocalText.Of("gap.stateEvicted"));
        Add(GapKind.UntrustedEvents, untrusted - previous.Untrusted, LocalText.Of("gap.untrusted"));
        return new Reported(current, evicted, untrusted);

        void Add(GapKind kind, long count, LocalText text)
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
    /// Ein Lauf einer Sitzung. <see cref="Tick"/>, <see cref="Flush"/>, <see cref="Evicted"/> und
    /// <see cref="Untrusted"/> sperren gegen den Verarbeitungsthread der Sitzung. <see cref="LoadInventory"/>
    /// liefert die Zahl verlorener Einträge.
    /// </summary>
    protected sealed record Pipeline(
        TraceSessionBase Session,
        Func<long> LoadInventory,
        Action<DateTime> Tick,
        Action Flush,
        Func<long> Evicted,
        Func<long>? Untrusted = null);

    /// <summary>Schon als Lücke gemeldete Stände der Zähler.</summary>
    private readonly record struct Reported(TraceCounters Counters, long Evicted, long Untrusted);
}
