using System.Data.Common;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;
using OpenSentinel.Network;
using OpenSentinel.Processes;
using OpenSentinel.RegistryMonitoring;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Verarbeitet die Ereignisse zu Datensätzen und speichert sie stapelweise. Nicht threadsicher.</summary>
/// <param name="replaceDamaged">
/// Stellt die schon geschlossene, beschädigte Datenbank beiseite und liefert eine neue. Ohne Angabe bleibt es beim Fehler.
/// </param>
internal sealed class ProcessRecorder(
    ProcessStore store,
    DevicePathResolver paths,
    FileInspector inspector,
    ILogger logger,
    AnalysisPipeline? analysis = null,
    Func<ProcessStore>? replaceDamaged = null)
{
    private const int MaxUnsaved = 20_000;
    private const int MaxUnsavedActivities = 100_000;
    private const int MaxUnsavedAlerts = 2000;
    private const int MaxUnsavedBaseline = 100_000;
    private const int ActivityBatch = 10_000;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(1);

    private ProcessStore? _store = store;
    private readonly ProcessTracker _tracker = new();
    private readonly Dictionary<ProcessKey, ProcessInfo> _unsaved = [];
    private readonly List<MonitoringGap> _gaps = [];
    private readonly ActivityAggregator _activities = new(Environment.ProcessId, ActivityAggregator.SystemDirectories());
    private readonly FileClassifier _fileClassifier = new();
    private List<FileActivity> _unsavedFiles = [];
    private List<RegistryActivity> _unsavedRegistry = [];
    private List<NetworkConnection> _unsavedConnections = [];
    private List<DnsQuery> _unsavedDns = [];
    private List<PacketRecord> _unsavedPackets = [];
    private List<PacketFlow> _unsavedFlows = [];
    private readonly Dictionary<Guid, Alert> _unsavedAlerts = [];
    private readonly Dictionary<(BaselineKind, string, string), BaselineEntry> _unsavedBaseline = [];
    private DateTime _nextFlush;
    private DateTime? _rundownRequested;
    private bool _openRecordsClosed;
    private bool _storageFailed;
    private bool _maintenanceFailed;
    private long _discarded;
    private DateTime _discardedSince;

    /// <summary>Die aktuelle Ablage; fehlt, solange eine beschädigte noch nicht ersetzt ist. Der Aufrufer gibt sie frei.</summary>
    public ProcessStore? Store => _store;

    public void BeginRundown(DateTime nowUtc)
    {
        if (analysis is not null)
        {
            analysis.Running = () => _tracker.Running;
        }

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
            Collect(_tracker.SetInspection(info.Key, new FileInspection(null, SignatureStatus.NotChecked, null, LocalText.Of("note.checkQueueFull"))));
        }
    }

    /// <summary>Ordnet einen Dateizugriff dem Prozess zu, der zu seiner Zeit die PID hatte.</summary>
    public void Handle(FileAccessRecord record)
    {
        record = record with { Path = paths.Resolve(record.Path), NewPath = paths.Resolve(record.NewPath) };
        var (key, quality) = _tracker.FindByProcessId(record.ProcessId, record.FirstUtc);
        // Beim Umbenennen zählt die genauere der beiden Kategorien.
        var before = _fileClassifier.Classify(record.Path);
        var after = _fileClassifier.Classify(record.NewPath);
        var category = before > after ? before : after;
        var attribution = Weaker(record.Attribution, quality);
        _activities.Add(record, key?.CreatedUtc, attribution, category);
        analysis?.ObserveFile(
            key, record.FirstUtc, record.LastUtc, record.Path, record.NewPath, category, record.Counters, attribution);
    }

    public void Handle(RegistryAccessRecord record)
    {
        var (key, quality) = _tracker.FindByProcessId(record.ProcessId, record.TimeUtc);
        var category = RegistryClassifier.Classify(record.Path, record.ValueName);
        _activities.Add(record, key?.CreatedUtc, quality, category);
        analysis?.ObserveRegistry(key, record.TimeUtc, record.Path, record.ValueName, category, record.Counters, quality);
    }

    /// <summary>Geladene Module werden nicht gespeichert, nur bewertet.</summary>
    public void Handle(ModuleLoad module)
    {
        var (key, quality) = _tracker.FindByProcessId(module.ProcessId, module.TimeUtc);
        analysis?.Observe(module, key, quality);
    }

    /// <summary>
    /// WMI-Abfragen werden nicht gespeichert, nur bewertet. WMI nennt PID und Startzeit; passt die Startzeit zu
    /// keinem bekannten Prozess, bleibt die Abfrage ohne Zuordnung, statt einen anderen mit derselben PID zu treffen.
    /// </summary>
    public void Handle(WmiAccess access)
    {
        var (key, quality) = _tracker.FindByProcessId(access.ProcessId, access.TimeUtc);
        if (key is { } process && (process.CreatedUtc - access.ProcessCreatedUtc).Duration() <= ProcessTracker.CommandLineTolerance)
        {
            analysis?.Observe(access, process, quality);
        }
    }

    public void Handle(NetworkConnection connection)
    {
        // Immer nach der ersten Zeit: So treffen auch spätere Zwischenstände denselben Prozess.
        var (key, quality) = _tracker.FindByProcessId(connection.ProcessId, connection.FirstUtc);
        // Eine Antwort von vor dem Prozessstart galt einem früheren Prozess mit derselben PID.
        var foreignName = key is not null && connection.HostNameUtc < key.Value.CreatedUtc;
        var attributed = connection with
        {
            ProcessCreatedUtc = key?.CreatedUtc,
            Attribution = quality,
            HostName = foreignName ? null : connection.HostName,
        };
        _activities.Add(attributed);
        analysis?.Observe(attributed);
    }

    public void Handle(DnsRecord record)
    {
        var (key, quality) = _tracker.FindByProcessId(record.ProcessId, record.TimeUtc);
        _activities.Add(new DnsQuery(
            record.ProcessId, key?.CreatedUtc, record.TimeUtc, record.Name, record.Type, record.Status, quality, record.Results, 1));
    }

    public void Handle(PacketRecord packet) => _unsavedPackets.Add(packet);

    public void Handle(PacketFlow flow) => _unsavedFlows.Add(flow);

    public void AddGap(MonitoringGap gap)
    {
        ServiceLog.MonitoringGap(logger, gap.Kind, gap.Count, gap.Text.Render(Texts.German));
        _gaps.Add(gap);

        // Den eigenen Ausfall nicht zurückgeben, sonst kann er sich selbst wieder auslösen.
        if (gap.Kind != GapKind.AnalysisFailed)
        {
            analysis?.Observe(gap);
        }
    }

    /// <summary>Speichert eine Bestätigung. Vorher alles Ausstehende, damit sie nicht einem höheren Stand gilt.</summary>
    public void Acknowledge(Acknowledgement acknowledgement, DateTime nowUtc)
    {
        var result = AcknowledgeResult.Rejected;
        if (Flush())
        {
            Guard(current => result = current.Acknowledge(acknowledgement.Id, acknowledgement.Seen, nowUtc));
        }

        // Nur beim ersten Mal, sonst ließe sich das Ereignisprotokoll füllen.
        if (result == AcknowledgeResult.Acknowledged)
        {
            ServiceLog.AlertAcknowledged(logger, acknowledgement.Id);
        }

        acknowledgement.Result.TrySetResult(result != AcknowledgeResult.Rejected);
    }

    /// <summary>Beim Beenden: eine letzte Auswertung ohne Wartezeit und alles speichern.</summary>
    public void Complete(DateTime nowUtc)
    {
        Tick(nowUtc);
        Analyze(nowUtc, force: true);
        Flush();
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
                Guard(current =>
                {
                    current.CloseOpenExcept(running, requested);
                    _openRecordsClosed = true;
                });
            }
        }

        FlushIfDue(nowUtc);
    }

    /// <summary>Speichert, wenn es Zeit ist oder viel ansteht; ohne den Prozessstand zu verändern.</summary>
    public void FlushIfDue(DateTime nowUtc)
    {
        Analyze(nowUtc);
        if (Deadline.IsDue(nowUtc, _nextFlush, FlushInterval) || _unsaved.Count >= 1000 || _activities.Count >= ActivityBatch
            || _unsavedPackets.Count + _unsavedFlows.Count >= ActivityBatch)
        {
            Flush();
            _nextFlush = nowUtc + FlushInterval;
        }
    }

    public bool Flush()
    {
        var (files, registry) = _activities.Take();
        _unsavedFiles.AddRange(files);
        _unsavedRegistry.AddRange(registry);
        var (connections, dns) = _activities.TakeNetwork();
        _unsavedConnections.AddRange(connections);
        _unsavedDns.AddRange(dns);
        var activities = _unsavedFiles.Count + _unsavedRegistry.Count + _unsavedConnections.Count + _unsavedDns.Count
            + _unsavedPackets.Count + _unsavedFlows.Count;
        if (_unsaved.Count == 0 && _gaps.Count == 0 && activities == 0 && _unsavedAlerts.Count == 0 && _unsavedBaseline.Count == 0)
        {
            return true;
        }

        // Was inzwischen verworfen werden musste, steht als Lücke dabei, sobald wieder gespeichert werden kann.
        IReadOnlyCollection<MonitoringGap> gaps = _discarded == 0
            ? _gaps
            : [.. _gaps, new MonitoringGap(
                _discardedSince, GapKind.StorageUnavailable, _discarded, LocalText.Of("gap.discarded"), DateTime.UtcNow)];
        string? maintenanceError = null;
        var saved = Guard(current =>
        {
            current.Save(
                _unsaved.Values, gaps, _unsavedFiles, _unsavedRegistry, _unsavedConnections, _unsavedDns,
                _unsavedPackets, _unsavedFlows, _unsavedAlerts.Values, _unsavedBaseline.Values);
            maintenanceError = current.MaintenanceError;
        });
        if (saved)
        {
            _discarded = 0;
            _unsavedAlerts.Clear();
            _unsavedBaseline.Clear();
            // Wie bei Speicherfehlern nur einmal je Störung melden.
            if (maintenanceError is { } error && !_maintenanceFailed)
            {
                ServiceLog.MaintenanceFailed(logger, error);
            }

            _maintenanceFailed = maintenanceError is not null;
        }

        // Nach einem Fehler wird erneut versucht, der Speicherbedarf aber begrenzt. Warnungen und Lernstand
        // haben eigene Grenzen und werden dabei nicht verworfen.
        if (saved || _unsaved.Count + _gaps.Count > MaxUnsaved || activities > MaxUnsavedActivities)
        {
            if (!saved)
            {
                var count = _unsaved.Count + _gaps.Count + activities;
                ServiceLog.DataDiscarded(logger, count);
                _discardedSince = _discarded == 0 ? DateTime.UtcNow : _discardedSince;
                _discarded += count;
            }

            _unsaved.Clear();
            _gaps.Clear();
            _unsavedFiles = [];
            _unsavedRegistry = [];
            _unsavedConnections = [];
            _unsavedDns = [];
            _unsavedPackets = [];
            _unsavedFlows = [];
        }

        return saved;
    }

    private static AttributionQuality Weaker(AttributionQuality left, AttributionQuality right) => left < right ? left : right;

    private void Collect(IReadOnlyList<ProcessInfo> changed)
    {
        foreach (var process in changed)
        {
            _unsaved[process.Key] = process;
            analysis?.Observe(process);
        }
    }

    private void Analyze(DateTime nowUtc, bool force = false)
    {
        if (analysis is null)
        {
            return;
        }

        var (alerts, baseline) = analysis.Evaluate(nowUtc, force);
        foreach (var alert in alerts)
        {
            // Ein neuer Stand ersetzt den noch nicht gespeicherten.
            _unsavedAlerts[alert.Id] = alert;
        }

        foreach (var entry in baseline)
        {
            _unsavedBaseline[(entry.Kind, entry.Program, entry.Target)] = entry;
        }

        // Nur bei anhaltendem Speicherfehler: die leichtesten und ältesten zuerst.
        while (_unsavedAlerts.Count > MaxUnsavedAlerts)
        {
            _unsavedAlerts.Remove(_unsavedAlerts.Values.MinBy(alert => (alert.Level, alert.LastUtc))!.Id);
        }

        if (_unsavedBaseline.Count > MaxUnsavedBaseline)
        {
            _unsavedBaseline.Clear();
        }

        foreach (var failure in analysis.TakeFailures())
        {
            AddGap(failure);
        }
    }

    private bool Guard(Action<ProcessStore> action)
    {
        try
        {
            action(_store ?? Replace());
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

            // Ersetzt wird beim nächsten Versuch. Bis dahin bleibt alles Ausstehende im Speicher.
            if (replaceDamaged is not null && ProcessStore.IsDamage(exception))
            {
                _store?.Dispose();
                _store = null;
            }

            return false;
        }
    }

    private ProcessStore Replace()
    {
        _store = replaceDamaged!();
        // Die neue Datenbank kennt noch keinen der laufenden Prozesse.
        foreach (var process in _tracker.Running)
        {
            _unsaved.TryAdd(process.Key, process);
        }

        return _store;
    }
}
