using System.Data.Common;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>
/// Prozessüberwachung: hält die ETW-Sitzungen am Laufen und reicht die Ereignisse weiter. Ihre Schleife
/// verarbeitet auch die Datei-, Registry- und Netzwerkzugriffe und die Pakete, damit alles in einem Thread bleibt.
/// </summary>
internal sealed class ProcessMonitor(
    IOptions<StorageOptions> options,
    TraceSessionNames sessionNames,
    ActivityBuffer activities,
    IOptions<AnalysisOptions> analysisOptions,
    IOptions<PacketCaptureOptions> captureOptions,
    IOptions<InterfaceOptions> interfaceOptions,
    AnalysisSources analysisSources,
    ILogger<ProcessMonitor> logger,
    ISignatureVerifier? verifier = null) : BackgroundService
{
    private const int MaxEventsPerRound = 5000;
    private const int MaxAcknowledgementsPerRound = 5;
    private const int MaxActivitiesPerRound = 20_000;
    // Bis dahin sind auch verspätet zugestellte Prozessstarts verarbeitet.
    private static readonly TimeSpan ActivityDelay = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan CounterInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);

    private static DateTime Now => DateTime.UtcNow;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await RunAsync(stoppingToken).ConfigureAwait(false);
        }
        finally
        {
            // Ohne Speicher sollen auch die anderen Überwachungen nicht starten; sonst ist es schon gesetzt.
            activities.Ready.TrySetResult(false);
        }
    }

    private async Task RunAsync(CancellationToken stoppingToken)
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
            RecordConfiguration(store);
        }
        catch (Exception exception) when (exception is StorageException or DbException or IOException or UnauthorizedAccessException)
        {
            ServiceLog.StorageUnavailable(logger, exception.Message);
            return;
        }

        using (store)
        {
            var inspector = new FileInspector(verifier);
            await using (inspector.ConfigureAwait(false))
            {
                var analysis = analysisOptions.Value.Enabled
                    ? new AnalysisPipeline(
                        () => AnalysisPipeline.CreateSettings(analysisOptions.Value, analysisSources),
                        store.ReadBaseline,
                        TimeProvider.System,
                        logger)
                    : null;
                var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, logger, analysis);
                activities.Ready.TrySetResult(true);
                await MonitorAsync(recorder, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Hält fest, was sich an den Einstellungen seit dem letzten Start geändert hat.</summary>
    private void RecordConfiguration(ProcessStore store)
    {
        var settings = ConfigurationSnapshot.Create(options.Value, captureOptions.Value, analysisOptions.Value, interfaceOptions.Value);
        foreach (var name in store.RecordConfiguration(settings, Now))
        {
            ServiceLog.ConfigurationChanged(logger, name);
        }
    }

    private async Task MonitorAsync(ProcessRecorder recorder, CancellationToken stoppingToken)
    {
        var delay = TimeSpan.FromSeconds(1);
        DateTime? gapStart = null;
        var gapReason = "";

        while (!stoppingToken.IsCancellationRequested)
        {
            activities.Running[GapSource.Process] = false;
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

                await IdleAsync(recorder, delay, stoppingToken).ConfigureAwait(false);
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

            activities.Running[GapSource.Process] = true;
            recorder.BeginRundown(requested);
            var previous = await PumpAsync(session, recorder, stoppingToken).ConfigureAwait(false);

            activities.Running[GapSource.Process] = false;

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
                await IdleAsync(recorder, delay, stoppingToken).ConfigureAwait(false);
                delay = Next(delay);
            }
        }

        if (gapStart is { } open)
        {
            recorder.AddGap(new MonitoringGap(open, GapKind.SessionEnded, 1, gapReason, Now));
        }

        // Datei-, Registry-, Netzwerküberwachung und Mitschnitt sind schon beendet; jetzt auch das Zurückgehaltene verarbeiten.
        while (PumpActivities(recorder, DateTime.MaxValue))
        {
            recorder.Flush();
        }

        recorder.Complete(Now);
    }

    // Während die Prozesssitzung nicht läuft, gehen die anderen Zugriffe weiter.
    private async Task IdleAsync(ProcessRecorder recorder, TimeSpan duration, CancellationToken stoppingToken)
    {
        var end = Now + duration;
        while (!stoppingToken.IsCancellationRequested && Now < end)
        {
            PumpActivities(recorder, Now - ActivityDelay);
            recorder.FlushIfDue(Now);
            await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
        }
    }

    /// <summary>Verarbeitet Zugriffe bis <paramref name="until"/>. Wahr, wenn noch weitere anstehen können.</summary>
    private bool PumpActivities(ProcessRecorder recorder, DateTime until)
    {
        // Jede kostet einen Schreibvorgang: Viele Bestätigungen dürfen die Überwachung nicht aufhalten.
        for (var i = 0; i < MaxAcknowledgementsPerRound && activities.Acknowledgements.Reader.TryRead(out var acknowledgement); i++)
        {
            recorder.Acknowledge(acknowledgement, Now);
        }

        while (activities.Gaps.Reader.TryRead(out var gap))
        {
            recorder.AddGap(gap);
        }

        var files = 0;
        while (files < MaxActivitiesPerRound && activities.Files.Reader.TryPeek(out var next) && next.LastUtc <= until
            && activities.Files.Reader.TryRead(out var record))
        {
            recorder.Handle(record);
            files++;
        }

        var registry = 0;
        while (registry < MaxActivitiesPerRound && activities.Registry.Reader.TryPeek(out var next) && next.TimeUtc <= until
            && activities.Registry.Reader.TryRead(out var record))
        {
            recorder.Handle(record);
            registry++;
        }

        var connections = 0;
        while (connections < MaxActivitiesPerRound && activities.Connections.Reader.TryPeek(out var next) && next.LastUtc <= until
            && activities.Connections.Reader.TryRead(out var connection))
        {
            recorder.Handle(connection);
            connections++;
        }

        var dns = 0;
        while (dns < MaxActivitiesPerRound && activities.Dns.Reader.TryPeek(out var next) && next.TimeUtc <= until
            && activities.Dns.Reader.TryRead(out var record))
        {
            recorder.Handle(record);
            dns++;
        }

        var modules = 0;
        while (modules < MaxActivitiesPerRound && activities.Modules.Reader.TryPeek(out var next) && next.TimeUtc <= until
            && activities.Modules.Reader.TryRead(out var module))
        {
            recorder.Handle(module);
            modules++;
        }

        var queries = 0;
        while (queries < MaxActivitiesPerRound && activities.Wmi.Reader.TryPeek(out var next) && next.TimeUtc <= until
            && activities.Wmi.Reader.TryRead(out var query))
        {
            recorder.Handle(query);
            queries++;
        }

        // Pakete werden erst beim Lesen zugeordnet und müssen nicht auf Prozessstarts warten.
        var packets = 0;
        while (packets < MaxActivitiesPerRound && activities.Packets.Reader.TryRead(out var packet))
        {
            recorder.Handle(packet);
            packets++;
        }

        var flows = 0;
        while (flows < MaxActivitiesPerRound && activities.PacketFlows.Reader.TryRead(out var flow))
        {
            recorder.Handle(flow);
            flows++;
        }

        return files == MaxActivitiesPerRound || registry == MaxActivitiesPerRound
            || connections == MaxActivitiesPerRound || dns == MaxActivitiesPerRound
            || packets == MaxActivitiesPerRound || flows == MaxActivitiesPerRound || modules == MaxActivitiesPerRound
            || queries == MaxActivitiesPerRound;
    }

    private async Task<TraceCounters> PumpAsync(ProcessTraceSession session, ProcessRecorder recorder, CancellationToken stoppingToken)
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

            var more = PumpActivities(recorder, Now - ActivityDelay);
            if (handled < MaxEventsPerRound && !more)
            {
                recorder.Tick(Now);
                await WaitAsync(PollInterval, stoppingToken).ConfigureAwait(false);
            }
            else if (handled < MaxEventsPerRound)
            {
                recorder.Tick(Now);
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
