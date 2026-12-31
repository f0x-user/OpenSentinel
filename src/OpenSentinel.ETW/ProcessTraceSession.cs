using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

public sealed record TraceSessionNames(string CoreSession = "OpenSentinel-Core", string SystemSession = "OpenSentinel-System");

/// <summary>Stände der Zähler seit dem Start der Sitzung.</summary>
public readonly record struct TraceCounters(long ReadErrors, long Dropped, long EventsLost);

/// <summary>
/// Die beiden ETW-Sitzungen der Prozessüberwachung. Die Rückrufe wandeln nur um und schreiben in einen
/// begrenzten Puffer. Ein Objekt wird nur einmal gestartet; für einen Neustart wird ein neues angelegt.
/// </summary>
public sealed class ProcessTraceSession(TraceSessionNames names) : IDisposable
{
    private const ulong ProcessKeyword = 0x10;
    private static readonly Guid KernelProcessProvider = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

    private readonly Channel<ProcessEvent> _events = Channel.CreateBounded<ProcessEvent>(50_000);
    private readonly TaskCompletionSource<string> _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<(TraceEventSession Session, Thread Thread)> _running = [];
    private TraceEventSession? _core;
    private TraceEventSession? _system;
    private long _readErrors;
    private long _dropped;
    private long _eventsLost;
    private volatile bool _stopping;

    public ChannelReader<ProcessEvent> Events => _events.Reader;

    /// <summary>Wird erfüllt, wenn eine Sitzung ohne eigenes Zutun endet; das Ergebnis beschreibt den Grund.</summary>
    public Task<string> Ended => _ended.Task;

    /// <summary>Grund, falls die Systemsitzung für die Kommandozeilen nicht gestartet werden konnte.</summary>
    public string? CommandLineError { get; private set; }

    /// <summary>Startet erst beide Sitzungen und fordert danach den Bestand an, damit keine Lücke entsteht.</summary>
    public void Start()
    {
        try
        {
            _core = new TraceEventSession(names.CoreSession);
            _core.EnableProvider(KernelProcessProvider, TraceEventLevel.Informational, ProcessKeyword);
            _core.Source.AllEvents += OnCoreEvent;
            StartSystemSession();
            Listen(_core);
            _core.CaptureState(KernelProcessProvider, ProcessKeyword);
        }
        catch
        {
            Stop();
            throw;
        }
    }

    public TraceCounters ReadCounters()
    {
        if (!_stopping && !_ended.Task.IsCompleted)
        {
            _eventsLost = (long)(_core?.EventsLost ?? 0) + (_system?.EventsLost ?? 0);
        }

        return new TraceCounters(Interlocked.Read(ref _readErrors), Interlocked.Read(ref _dropped), _eventsLost);
    }

    /// <summary>Beendet die eigenen Sitzungen. Bereits gepufferte Ereignisse bleiben in <see cref="Events"/> lesbar.</summary>
    public void Stop()
    {
        if (_stopping)
        {
            return;
        }

        _stopping = true;
        foreach (var (session, thread) in _running)
        {
            // Eine von außen beendete Sitzung wird nicht erneut angehalten: Der Name kann inzwischen neu vergeben sein.
            if (session.StopOnDispose)
            {
                session.Stop(noThrow: true);
            }

            thread.Join(TimeSpan.FromSeconds(10));
        }

        _core?.Dispose();
        _system?.Dispose();
        _events.Writer.TryComplete();
    }

    public void Dispose() => Stop();

    private void StartSystemSession()
    {
        try
        {
            _system = new TraceEventSession(names.SystemSession);
            _system.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
            _system.Source.Kernel.ProcessStart += data => OnCommandLine(data, isRundown: false);
            _system.Source.Kernel.ProcessDCStart += data => OnCommandLine(data, isRundown: true);
            Listen(_system);
        }
        // Ohne freie Systemsitzung läuft die Überwachung ohne Kommandozeilen weiter.
        catch (Exception exception)
        {
            CommandLineError = exception.Message;
            _system?.Dispose();
            _system = null;
        }
    }

    private void Listen(TraceEventSession session)
    {
        var name = session.SessionName;
        var thread = new Thread(() =>
        {
            var reason = "Sitzung wurde von außen beendet";
            try
            {
                session.Source.Process();
            }
            catch (Exception exception)
            {
                reason = exception.Message;
            }

            if (!_stopping)
            {
                session.StopOnDispose = false;
                _ended.TrySetResult($"{name}: {reason}");
            }
        })
        {
            IsBackground = true,
            Name = name,
        };
        thread.Start();
        _running.Add((session, thread));
    }

    private void OnCoreEvent(TraceEvent data)
    {
        if (data.ProviderGuid != KernelProcessProvider)
        {
            return;
        }

        // Ereignisse: 1 Start, 2 Ende, 15 Bestand.
        var id = (int)data.ID;
        if (id is not (1 or 2 or 15))
        {
            return;
        }

        try
        {
            var time = data.TimeStamp.ToUniversalTime();
            var payload = data.EventData();
            ProcessEvent? result = null;
            if (id == 2)
            {
                if (KernelProcessEventReader.TryReadStop(payload, data.Version, time, out var stopped))
                {
                    result = stopped;
                }
            }
            else if (id == 1
                ? KernelProcessEventReader.TryReadStart(payload, data.Version, time, out var started)
                : KernelProcessEventReader.TryReadRundown(payload, data.Version, time, out started))
            {
                result = started;
            }

            if (result is null)
            {
                Interlocked.Increment(ref _readErrors);
            }
            else
            {
                Write(result);
            }
        }
        // Eine Ausnahme im Rückruf würde die Verarbeitung der Sitzung abbrechen; sie wird stattdessen gezählt.
        catch (Exception)
        {
            Interlocked.Increment(ref _readErrors);
        }
    }

    private void OnCommandLine(ProcessTraceData data, bool isRundown)
    {
        try
        {
            var commandLine = data.CommandLine;
            if (!string.IsNullOrEmpty(commandLine))
            {
                Write(new CommandLineObserved(data.TimeStamp.ToUniversalTime(), data.ProcessID, commandLine, isRundown));
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _readErrors);
        }
    }

    private void Write(ProcessEvent processEvent)
    {
        if (!_events.Writer.TryWrite(processEvent))
        {
            Interlocked.Increment(ref _dropped);
        }
    }
}
