using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>
/// Führt Prozess-, Datei-, Registry- und Netzbeobachtungen zu Vorgängen zusammen und bewertet sie. Zeiten
/// kommen aus den Ereignissen; die Reihenfolge der Eingaben spielt keine Rolle. Ohne Uhr-, Datei- und
/// Netzzugriff, nicht threadsicher.
/// </summary>
public sealed partial class BehaviorAnalyzer
{
    public const int MaxProcesses = 20_000;
    public const int MaxConnections = 50_000;
    public const int MaxArchivePaths = 5000;
    public const int MaxGaps = 200;

    private static readonly TimeSpan EvaluateInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan Retention = TimeSpan.FromMinutes(15);

    private readonly AnalysisSettings _settings;
    private readonly DateTime _startUtc;
    private readonly Baseline _baseline;
    private readonly Dictionary<ProcessKey, ProcessBehavior> _processes = [];
    private readonly Dictionary<ProcessKey, HashSet<ProcessKey>> _children = [];
    private readonly BoundedMap<ConnectionKey, (DateTime LastUtc, long Sent, long Received)> _connections = new(MaxConnections);
    private readonly BoundedMap<string, ArchiveUsers> _archives = new(MaxArchivePaths);
    private readonly Queue<MonitoringGap> _gaps = new();
    private readonly List<MonitoringGap> _newGaps = [];
    private readonly HashSet<ProcessKey> _dirty = [];
    private readonly AlertLedger _ledger = new();
    private readonly OperationBuilder _operations;
    private readonly ProgramComparison _programs;
    private Exception? _failure;
    private DateTime _nextEvaluate;
    private DateTime _nextSweep;

    /// <param name="stored">Liest eine gespeicherte Warnung, damit Warnungen je Programm darauf aufsetzen.</param>
    public BehaviorAnalyzer(
        AnalysisSettings settings, IEnumerable<BaselineEntry> baseline, DateTime startUtc, Func<Guid, Alert?>? stored = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(baseline);
        _settings = settings;
        _startUtc = startUtc;
        var entries = baseline.ToArray();
        _baseline = new Baseline(entries, startUtc);
        _operations = new OperationBuilder(_processes, _children, _archives);
        _programs = new ProgramComparison(settings, entries, startUtc, _processes, _children, stored);
    }

    /// <summary>Anzahl der gemerkten Prozesse.</summary>
    public int ProcessCount => _processes.Count;

    /// <summary>
    /// Bewertet die geänderten Vorgänge, höchstens einmal je Sekunde. Mit <paramref name="force"/>, etwa beim
    /// Beenden, sofort und einschließlich der noch zurückgehaltenen Stände.
    /// </summary>
    public IReadOnlyList<Alert> Evaluate(DateTime nowUtc, bool force = false)
    {
        if (!force && !Deadline.IsDue(nowUtc, _nextEvaluate, EvaluateInterval))
        {
            return [];
        }

        _nextEvaluate = nowUtc + EvaluateInterval;
        if (Deadline.IsDue(nowUtc, _nextSweep, SweepInterval))
        {
            _nextSweep = nowUtc + SweepInterval;
            Sweep(nowUtc - Retention);
        }

        var alerts = new Dictionary<Guid, Alert>();
        var done = new HashSet<ProcessKey>();
        var gaps = _gaps.ToArray();
        foreach (var key in _dirty.OrderBy(key => key.CreatedUtc).ThenBy(key => key.ProcessId))
        {
            if (!_processes.TryGetValue(key, out var process))
            {
                continue;
            }

            // Je Baum nur einmal, auch wenn viele seiner Prozesse geändert sind.
            if (done.Contains(_operations.Root(process).Key))
            {
                continue;
            }

            try
            {
                if (Evaluate(process, done, gaps, nowUtc) is { } alert)
                {
                    alerts[alert.Id] = alert;
                }
            }
            catch (Exception exception)
            {
                // Ein einzelner Vorgang darf die Bewertung der übrigen nicht verhindern.
                _failure ??= exception;
            }
        }

        // Nach den Vorgängen, damit deren Warnungen schon bekannt sind.
        foreach (var alert in _programs.Evaluate(
            _dirty, gaps, nowUtc, process => _ledger.Level(_operations.Build(process).Root), exception => _failure ??= exception))
        {
            alerts[alert.Id] = alert;
        }

        _dirty.Clear();
        foreach (var alert in _newGaps.SelectMany(gap => _ledger.Gap(gap, nowUtc))
            .Concat(_ledger.Due(nowUtc, force))
            .Concat(_programs.Due(nowUtc, force)))
        {
            alerts[alert.Id] = alert;
        }

        _newGaps.Clear();
        return [.. alerts.Values];
    }

    /// <summary>Der erste Fehler beim Bewerten einzelner Vorgänge seit dem letzten Aufruf.</summary>
    public Exception? TakeFailure()
    {
        var failure = _failure;
        _failure = null;
        return failure;
    }

    private Alert? Evaluate(ProcessBehavior process, HashSet<ProcessKey> done, MonitoringGap[] gaps, DateTime nowUtc)
    {
        var operation = _operations.Build(process);
        done.UnionWith(operation.Roots);
        // Geschützte Programme allein ergeben nie eine Warnung.
        if (!_ledger.HasAlert(operation.Root) && operation.Members.All(member => member.Role == ProgramRole.Protected))
        {
            return null;
        }

        var context = IndicatorRules.Evaluate(operation, _settings, _baseline, _processes, _startUtc, nowUtc);
        return _ledger.Update(operation.Root, AlertBuilder.Build(context, gaps, nowUtc), Role, nowUtc);
    }

    private ProgramRole? Role(ProcessKey key) => _processes.TryGetValue(key, out var process) ? process.Role : null;

    /// <summary>Seit dem letzten Aufruf neue oder geänderte Einträge.</summary>
    public IReadOnlyList<BaselineEntry> TakeBaseline() => [.. _baseline.Take(), .. _programs.Memory.Take()];

    // Vergisst alte Fakten und beendete Prozesse. Vorfahren noch gemerkter Prozesse bleiben für den Baum.
    private void Sweep(DateTime cutoffUtc)
    {
        while (_gaps.TryPeek(out var gap) && (gap.EndUtc ?? gap.TimeUtc) < cutoffUtc)
        {
            _gaps.Dequeue();
        }

        foreach (var process in _processes.Values)
        {
            process.Prune(cutoffUtc);
            process.NearSystemData = false;
        }

        foreach (var process in _processes.Values)
        {
            if (process.SystemData.Count > 0 || SystemDataRules.Kinds(process).Count > 0)
            {
                MarkSystemData(process);
            }
        }

        for (var pass = 0; pass <= OperationBuilder.MaxDepth; pass++)
        {
            var expired = _processes.Values
                .Where(process => process.LastSeenUtc < cutoffUtc
                    && (process.Info is null || process.Info.EndedUtc < cutoffUtc)
                    && !_children.ContainsKey(process.Key))
                .ToArray();
            if (expired.Length == 0)
            {
                return;
            }

            foreach (var process in expired)
            {
                Remove(process);
            }
        }
    }

    private void Remove(ProcessBehavior process)
    {
        _processes.Remove(process.Key);
        _ledger.Forget(process.Key);
        _programs.Remove(process);
        if (process.Info?.ParentKey is { } parent && _children.TryGetValue(parent, out var siblings))
        {
            siblings.Remove(process.Key);
            if (siblings.Count == 0)
            {
                _children.Remove(parent);
            }
        }
    }

    private readonly record struct ConnectionKey(
        int ProcessId, DateTime ProcessCreatedUtc, DateTime FirstUtc, NetworkProtocol Protocol,
        string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort);
}
