using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>
/// Die beiden ETW-Sitzungen der Prozessüberwachung. Die Rückrufe wandeln nur um und schreiben in einen
/// begrenzten Puffer. Gepufferte Ereignisse bleiben nach dem Beenden in <see cref="Events"/> lesbar.
/// </summary>
public sealed class ProcessTraceSession(TraceSessionNames names) : TraceSessionBase
{
    private const ulong ProcessKeyword = 0x10;
    private static readonly Guid KernelProcessProvider = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

    private readonly Channel<ProcessEvent> _events = Channel.CreateBounded<ProcessEvent>(50_000);
    private TraceEventSession? _core;
    private TraceEventSession? _system;

    public ChannelReader<ProcessEvent> Events => _events.Reader;

    /// <summary>Grund, falls die Systemsitzung für die Kommandozeilen nicht gestartet werden konnte.</summary>
    public string? CommandLineError { get; private set; }

    /// <summary>Startet erst beide Sitzungen und fordert danach den Bestand an, damit keine Lücke entsteht.</summary>
    public override void Start()
    {
        try
        {
            _core = Own(new TraceEventSession(names.CoreSession));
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

    protected override void OnStopped() => _events.Writer.TryComplete();

    private void StartSystemSession()
    {
        try
        {
            _system = Own(new TraceEventSession(names.SystemSession));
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
                CountReadError();
            }
            else
            {
                Write(result);
            }
        }
        // Eine Ausnahme im Rückruf würde die Verarbeitung der Sitzung abbrechen; sie wird stattdessen gezählt.
        catch (Exception)
        {
            CountReadError();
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
            CountReadError();
        }
    }

    private void Write(ProcessEvent processEvent)
    {
        if (!_events.Writer.TryWrite(processEvent))
        {
            CountDropped();
        }
    }
}
