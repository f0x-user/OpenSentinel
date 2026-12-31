using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.RegistryMonitoring;

namespace OpenSentinel.Service;

/// <summary>Registry-Überwachung. Der Correlator läuft im Verarbeitungsthread der Sitzung.</summary>
internal sealed class RegistryMonitor(ActivityBuffer buffer, TraceSessionNames sessionNames, ILogger<RegistryMonitor> logger)
    : ActivityMonitor(buffer, GapSource.Registry, logger)
{
    private readonly ActivityBuffer _buffer = buffer;

    protected override Pipeline CreatePipeline()
    {
        var gate = new Lock();
        var correlator = new RegistryActivityCorrelator(record => Forward(_buffer.Registry.Writer, record));
        var session = new RegistryTraceSession(sessionNames, registryEvent =>
        {
            lock (gate)
            {
                correlator.Handle(registryEvent);
            }
        });
        return new Pipeline(
            session,
            () => InventoryTrace.Run(sessionNames.InventorySession, null, (kcb, name) =>
            {
                lock (gate)
                {
                    correlator.AddInventory(kcb, name);
                }
            }),
            // Ohne Zurückhalten ist nichts anzustoßen oder nachzureichen.
            _ => { },
            () => { },
            () =>
            {
                lock (gate)
                {
                    return correlator.Evicted;
                }
            });
    }
}
