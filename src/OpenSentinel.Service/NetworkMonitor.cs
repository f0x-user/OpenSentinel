using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Network;

namespace OpenSentinel.Service;

/// <summary>Netzwerk- und DNS-Überwachung. Der Correlator läuft im Verarbeitungsthread der Sitzung.</summary>
internal sealed class NetworkMonitor(ActivityBuffer buffer, TraceSessionNames sessionNames, ILogger<NetworkMonitor> logger)
    : ActivityMonitor(buffer, GapSource.Network, logger)
{
    private readonly ActivityBuffer _buffer = buffer;
    private readonly ServiceIdentity _dnsService = new("Dnscache");

    protected override Pipeline CreatePipeline()
    {
        var gate = new Lock();
        var correlator = new ConnectionCorrelator(
            connection => Forward(_buffer.Connections.Writer, connection),
            record => Forward(_buffer.Dns.Writer, record),
            _dnsService.IsService);
        var session = new NetworkTraceSession(sessionNames, networkEvent =>
        {
            lock (gate)
            {
                correlator.Handle(networkEvent);
            }
        });
        return new Pipeline(
            session,
            // Es gibt keinen Bestand: Vorher geöffnete Verbindungen erscheinen mit ihrem ersten Verkehr.
            () => 0,
            now =>
            {
                lock (gate)
                {
                    correlator.Tick(now);
                }
            },
            () =>
            {
                lock (gate)
                {
                    correlator.Flush();
                }
            },
            () =>
            {
                lock (gate)
                {
                    return correlator.Evicted;
                }
            },
            () =>
            {
                lock (gate)
                {
                    return correlator.Untrusted;
                }
            });
    }
}
