using System.Data.Common;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Verarbeitet die Ereignisse zu Datensätzen und speichert sie stapelweise. Nicht threadsicher.</summary>
internal sealed class ProcessRecorder(
    ProcessStore store,
    DevicePathResolver paths,
    FileInspector inspector,
    ILogger logger)
{
    private const int MaxUnsaved = 20_000;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(1);

    private readonly ProcessTracker _tracker = new();
    private readonly Dictionary<ProcessKey, ProcessInfo> _unsaved = [];
    private readonly List<MonitoringGap> _gaps = [];
    private DateTime _nextFlush;
    private DateTime? _rundownRequested;
    private bool _openRecordsClosed;
    private bool _storageFailed;

    public void BeginRundown(DateTime nowUtc)
    {
        _rundownRequested = nowUtc;
        _tracker.BeginRundown(nowUtc);
    }

    public void Handle(ProcessEvent processEvent, DateTime nowUtc)
    {
        if (processEvent is ProcessStarted started)
        {
            processEvent = started with { ImagePath = paths.Resolve(started.ImagePath) };
        }

        Collect(_tracker.Apply(processEvent, nowUtc));

        if (processEvent is ProcessStarted process
            && _tracker.Find(new ProcessKey(process.ProcessId, process.CreatedUtc)) is { Inspection: null, ImagePath: { } path } info
            && !inspector.TryEnqueue(info.Key, path))
        {
            Collect(_tracker.SetInspection(info.Key, new FileInspection(null, SignatureStatus.NotChecked, null, "Prüfwarteschlange voll.")));
        }
    }

    public void AddGap(MonitoringGap gap)
    {
        ServiceLog.MonitoringGap(logger, gap.Kind, gap.Count, gap.Text);
        _gaps.Add(gap);
    }

    /// <summary>Regelmäßig aufrufen, aber erst wenn alle anstehenden Ereignisse verarbeitet sind.</summary>
    public void Tick(DateTime nowUtc)
    {
        while (inspector.Results.TryRead(out var result))
        {
            Collect(_tracker.SetInspection(result.Key, result.Result));
        }

        Collect(_tracker.Tick(nowUtc));

        if (_rundownRequested is { } requested && !_tracker.IsRundownPending)
        {
            _rundownRequested = null;
            var running = _tracker.RunningKeys.ToList();
            ServiceLog.MonitoringStarted(logger, running.Count);
            if (!_openRecordsClosed && Flush())
            {
                // Datensätze aus einem früheren Lauf, deren Prozess nicht mehr existiert.
                Guard(() =>
                {
                    store.CloseOpenExcept(running, requested);
                    _openRecordsClosed = true;
                });
            }
        }

        if (nowUtc >= _nextFlush || _unsaved.Count >= 1000)
        {
            Flush();
            _nextFlush = nowUtc + FlushInterval;
        }
    }

    public bool Flush()
    {
        if (_unsaved.Count == 0 && _gaps.Count == 0)
        {
            return true;
        }

        var saved = Guard(() => store.Save(_unsaved.Values, _gaps));
        // Nach einem Fehler wird erneut versucht, der Speicherbedarf aber begrenzt.
        if (saved || _unsaved.Count + _gaps.Count > MaxUnsaved)
        {
            if (!saved)
            {
                ServiceLog.DataDiscarded(logger, _unsaved.Count + _gaps.Count);
            }

            _unsaved.Clear();
            _gaps.Clear();
        }

        return saved;
    }

    private void Collect(IReadOnlyList<ProcessInfo> changed)
    {
        foreach (var process in changed)
        {
            _unsaved[process.Key] = process;
        }
    }

    private bool Guard(Action action)
    {
        try
        {
            action();
            _storageFailed = false;
            return true;
        }
        catch (Exception exception) when (exception is DbException or StorageException or IOException or UnauthorizedAccessException)
        {
            // Nur einmal je Störung melden, sonst jede Sekunde.
            if (!_storageFailed)
            {
                ServiceLog.StorageError(logger, exception.Message);
                _storageFailed = true;
            }

            return false;
        }
    }
}
