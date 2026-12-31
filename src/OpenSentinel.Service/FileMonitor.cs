using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;

namespace OpenSentinel.Service;

/// <summary>Dateiüberwachung. Der Correlator läuft im Verarbeitungsthread der Sitzung.</summary>
internal sealed class FileMonitor(ActivityBuffer buffer, TraceSessionNames sessionNames, ILogger<FileMonitor> logger)
    : ActivityMonitor(buffer, GapSource.File, logger)
{
    private readonly ActivityBuffer _buffer = buffer;

    protected override Pipeline CreatePipeline()
    {
        var gate = new Lock();
        var correlator = new FileActivityCorrelator(record => Forward(_buffer.Files.Writer, record));
        var session = new FileTraceSession(sessionNames, Locked<FileEvent>(correlator.Handle));
        return new Pipeline(
            session,
            () => InventoryTrace.Run(sessionNames.InventorySession, LockedPair<ulong, string>(correlator.AddInventory), null),
            Locked<DateTime>(correlator.Tick),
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
            });

        Action<T> Locked<T>(Action<T> action) => value =>
        {
            lock (gate)
            {
                action(value);
            }
        };

        Action<T1, T2> LockedPair<T1, T2>(Action<T1, T2> action) => (first, second) =>
        {
            lock (gate)
            {
                action(first, second);
            }
        };
    }
}
