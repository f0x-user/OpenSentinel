using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>
/// Private Systemsitzung der Registry-Überwachung. Der Manifest-Provider liefert keine Schlüsselnamen.
/// <paramref name="handle"/> läuft im Verarbeitungsthread der Sitzung.
/// </summary>
public sealed class RegistryTraceSession(TraceSessionNames names, Action<RegistryEvent> handle) : TraceSessionBase
{
    public override void Start()
    {
        try
        {
            var session = Own(new TraceEventSession(names.RegistrySession));
            session.BufferSizeMB = 256;
            session.EnableKernelProvider(KernelTraceEventParser.Keywords.Registry);
            session.Source.Kernel.All += OnEvent;
            Listen(session);
        }
        catch
        {
            Stop();
            throw;
        }
    }

    private void OnEvent(TraceEvent data)
    {
        try
        {
            if (data is not RegistryTraceData || KernelRegistryEventReader.OperationFor(data.OpcodeName) is not { } operation)
            {
                return;
            }

            if (KernelRegistryEventReader.TryRead(
                operation, data.Version, data.EventData(), data.TimeStamp.ToUniversalTime(), data.ProcessID, out var result))
            {
                handle(result);
            }
            else
            {
                CountReadError();
            }
        }
        catch (Exception)
        {
            CountReadError();
        }
    }
}
