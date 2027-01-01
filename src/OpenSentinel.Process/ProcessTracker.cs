using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;

namespace OpenSentinel.Processes;

/// <summary>
/// Führt die Ereignisse zu Prozessen zusammen. Nicht threadsicher und ohne Uhrzugriff: Die Zeit wird
/// übergeben. Jeder Aufruf liefert die dabei geänderten Prozesse.
/// </summary>
public sealed class ProcessTracker
{
    public static readonly TimeSpan CommandLineTolerance = TimeSpan.FromMilliseconds(50);
    public static readonly TimeSpan PendingCommandLineLifetime = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan EndedLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan RundownDuration = TimeSpan.FromSeconds(5);
    public const int MaxEnded = 20_000;

    private readonly Dictionary<ProcessKey, Entry> _entries = [];
    private readonly Dictionary<int, List<Entry>> _byProcessId = [];
    private readonly Dictionary<ulong, Entry> _bySequence = [];
    private readonly Dictionary<ulong, List<Entry>> _waitingBySequence = [];
    private readonly Dictionary<int, List<Entry>> _waitingByParentId = [];
    private readonly Dictionary<int, List<PendingCommandLine>> _pending = [];
    private readonly Queue<(Entry Entry, DateTime Added)> _ended = new();
    private readonly HashSet<Entry> _changed = [];
    private DateTime? _rundownRequested;

    /// <summary>Wahr, solange der angeforderte Bestand noch nicht als vollständig gilt.</summary>
    public bool IsRundownPending => _rundownRequested is not null;

    public IEnumerable<ProcessInfo> Running =>
        _entries.Values.Where(entry => entry.Info.EndedUtc is null).Select(entry => entry.Info);

    public IEnumerable<ProcessKey> RunningKeys => Running.Select(info => info.Key);

    public ProcessInfo? Find(ProcessKey key) => _entries.GetValueOrDefault(key)?.Info;

    /// <summary>
    /// Der jüngste Prozess mit dieser PID, der bis <paramref name="timeUtc"/> erstellt wurde. Die Zuordnung ist
    /// exakt, wenn er da noch lebte, sonst abgeleitet; ohne Treffer unbekannt.
    /// </summary>
    public (ProcessKey? Key, AttributionQuality Quality) FindByProcessId(int processId, DateTime timeUtc)
    {
        var entry = _byProcessId.GetValueOrDefault(processId)?
            .Where(candidate => candidate.Info.Key.CreatedUtc <= timeUtc)
            .MaxBy(candidate => candidate.Info.Key.CreatedUtc);
        if (entry is null)
        {
            return (null, AttributionQuality.Unknown);
        }

        var alive = entry.Info.EndedUtc is null || entry.Info.EndedUtc >= timeUtc;
        return (entry.Info.Key, alive ? AttributionQuality.Exact : AttributionQuality.Inferred);
    }

    /// <summary>
    /// Vor jedem angeforderten Bestand aufrufen. Laufend geglaubte Prozesse, die darin fehlen, werden nach
    /// <see cref="RundownDuration"/> von <see cref="Tick"/> als beendet markiert.
    /// </summary>
    public void BeginRundown(DateTime nowUtc)
    {
        _rundownRequested = nowUtc;
        foreach (var entry in _entries.Values)
        {
            entry.Unconfirmed = entry.Info.EndedUtc is null;
        }
    }

    public IReadOnlyList<ProcessInfo> Apply(ProcessEvent processEvent, DateTime nowUtc)
    {
        switch (processEvent)
        {
            case ProcessStarted started:
                Start(started);
                break;
            case ProcessStopped stopped:
                Stop(stopped, nowUtc);
                break;
            case CommandLineObserved observed:
                Observe(observed, nowUtc);
                break;
        }

        return TakeChanged();
    }

    public IReadOnlyList<ProcessInfo> SetInspection(ProcessKey key, FileInspection inspection)
    {
        if (_entries.TryGetValue(key, out var entry))
        {
            Update(entry, entry.Info with { Inspection = inspection });
        }

        return TakeChanged();
    }

    /// <summary>Verfall von Kommandozeilen und beendeten Prozessen, Abschluss des Bestands.</summary>
    public IReadOnlyList<ProcessInfo> Tick(DateTime nowUtc)
    {
        foreach (var (processId, list) in _pending.ToArray())
        {
            list.RemoveAll(pending => nowUtc - pending.Received >= PendingCommandLineLifetime);
            if (list.Count == 0)
            {
                _pending.Remove(processId);
            }
        }

        if (_rundownRequested is { } requested && (nowUtc - requested).Duration() >= RundownDuration)
        {
            foreach (var entry in _entries.Values.Where(entry => entry.Unconfirmed))
            {
                entry.Unconfirmed = false;
                entry.ClosedByRundown = true;
                Update(entry, entry.Info with { EndedUtc = requested });
                _ended.Enqueue((entry, nowUtc));
            }

            _rundownRequested = null;
        }

        while (_ended.TryPeek(out var oldest) && (_ended.Count > MaxEnded || nowUtc - oldest.Added >= EndedLifetime))
        {
            _ended.Dequeue();
            if (oldest.Entry.Info.EndedUtc is not null)
            {
                Remove(oldest.Entry);
            }
        }

        return TakeChanged();
    }

    private void Start(ProcessStarted started)
    {
        var key = new ProcessKey(started.ProcessId, started.CreatedUtc);
        var isNew = !_entries.TryGetValue(key, out var entry);
        entry ??= new Entry { Info = new ProcessInfo { Key = key } };

        var info = entry.Info;
        var merged = info with
        {
            SequenceNumber = info.SequenceNumber ?? started.SequenceNumber,
            ParentProcessId = info.ParentProcessId ?? started.ParentProcessId,
            SessionId = info.SessionId ?? started.SessionId,
            IsElevated = info.IsElevated ?? started.IsElevated,
            ImagePath = info.ImagePath ?? (started.ImagePath.Length == 0 ? null : started.ImagePath),
        };

        // Ein nur wegen eines unvollständigen Bestands geschlossener Prozess läuft doch noch.
        if (entry.ClosedByRundown)
        {
            entry.ClosedByRundown = false;
            merged = merged with { EndedUtc = null };
        }

        entry.ParentSequence ??= started.ParentSequenceNumber;
        entry.Unconfirmed = false;
        if (started.IsRundown)
        {
            entry.InRundown = true;
        }
        else
        {
            entry.StartedAt = started.TimestampUtc;
        }

        Update(entry, merged);
        if (isNew)
        {
            Add(entry);
        }

        // Ein zuvor nur durch sein Ende bekannter Prozess erfährt seinen Elternprozess erst jetzt.
        if (info.ParentProcessId is null)
        {
            ResolveParent(entry);
        }

        if (isNew)
        {
            ResolveChildren(entry);
        }

        AttachPending(entry);
    }

    private void Stop(ProcessStopped stopped, DateTime nowUtc)
    {
        var key = new ProcessKey(stopped.ProcessId, stopped.CreatedUtc);
        var isNew = !_entries.TryGetValue(key, out var entry);
        // Ende ohne bekannten Start: als unvollständiger Datensatz führen.
        entry ??= new Entry { Info = new ProcessInfo { Key = key, SequenceNumber = stopped.SequenceNumber } };

        entry.Unconfirmed = false;
        entry.ClosedByRundown = false;
        Update(entry, entry.Info with { EndedUtc = stopped.ExitedUtc, ExitCode = stopped.ExitCode });
        _ended.Enqueue((entry, nowUtc));
        if (isNew)
        {
            Add(entry);
            ResolveChildren(entry);
        }
    }

    private void Observe(CommandLineObserved observed, DateTime nowUtc)
    {
        var pending = new PendingCommandLine(
            observed.TimestampUtc, CommandLineRedactor.Redact(observed.CommandLine), observed.IsRundown, nowUtc);

        var match = _byProcessId.GetValueOrDefault(observed.ProcessId)?
            .Where(entry => Matches(entry, pending))
            .MinBy(entry => Distance(entry, pending));
        if (match is not null)
        {
            SetCommandLine(match, pending.CommandLine);
            return;
        }

        if (!_pending.TryGetValue(observed.ProcessId, out var list))
        {
            _pending[observed.ProcessId] = list = [];
        }

        list.Add(pending);
    }

    private void AttachPending(Entry entry)
    {
        var processId = entry.Info.Key.ProcessId;
        if (!_pending.TryGetValue(processId, out var list))
        {
            return;
        }

        var match = list.Where(pending => Matches(entry, pending)).MinBy(pending => Distance(entry, pending));
        if (match is null)
        {
            return;
        }

        SetCommandLine(entry, match.CommandLine);
        list.Remove(match);
        if (list.Count == 0)
        {
            _pending.Remove(processId);
        }
    }

    private static bool Matches(Entry entry, PendingCommandLine pending) =>
        pending.IsRundown
            // Der Prozess muss zum Zeitpunkt des Bestandsereignisses gelebt haben; damit ist die PID eindeutig.
            ? entry.InRundown
                && entry.Info.Key.CreatedUtc < pending.Timestamp
                && (entry.Info.EndedUtc is null || entry.Info.EndedUtc > pending.Timestamp)
            : entry.StartedAt is not null && Distance(entry, pending) <= CommandLineTolerance;

    private static TimeSpan Distance(Entry entry, PendingCommandLine pending) =>
        (pending.Timestamp - (entry.StartedAt ?? entry.Info.Key.CreatedUtc)).Duration();

    private void SetCommandLine(Entry entry, string commandLine)
    {
        if (entry.Info.CommandLine is null)
        {
            Update(entry, entry.Info with { CommandLine = commandLine });
        }
    }

    // Mit Sequenznummer ist nur ein exakter Treffer zulässig; die PID allein könnte inzwischen neu vergeben sein.
    private void ResolveParent(Entry child)
    {
        if (child.ParentSequence is { } sequence)
        {
            if (_bySequence.TryGetValue(sequence, out var parent))
            {
                Link(child, parent, AttributionQuality.Exact);
            }
            else
            {
                Append(_waitingBySequence, sequence, child);
            }
        }
        else if (child.Info.ParentProcessId is { } parentId && parentId != 0)
        {
            var parent = _byProcessId.GetValueOrDefault(parentId)?
                .Where(candidate => CouldBeParent(candidate, child))
                .MaxBy(candidate => candidate.Info.Key.CreatedUtc);
            if (parent is not null)
            {
                Link(child, parent, AttributionQuality.Inferred);
            }
            else
            {
                Append(_waitingByParentId, parentId, child);
            }
        }
    }

    // Im Bestand kann ein Kind vor seinem Elternprozess eintreffen.
    private void ResolveChildren(Entry parent)
    {
        if (parent.Info.SequenceNumber is { } sequence && _waitingBySequence.Remove(sequence, out var exact))
        {
            foreach (var child in exact)
            {
                Link(child, parent, AttributionQuality.Exact);
            }
        }

        var parentId = parent.Info.Key.ProcessId;
        if (_waitingByParentId.TryGetValue(parentId, out var waiting))
        {
            foreach (var child in waiting.Where(child => CouldBeParent(parent, child)).ToArray())
            {
                Link(child, parent, AttributionQuality.Inferred);
                waiting.Remove(child);
            }

            if (waiting.Count == 0)
            {
                _waitingByParentId.Remove(parentId);
            }
        }
    }

    private static bool CouldBeParent(Entry parent, Entry child) =>
        parent.Info.Key.CreatedUtc < child.Info.Key.CreatedUtc
        && (parent.Info.EndedUtc is null || parent.Info.EndedUtc >= child.Info.Key.CreatedUtc);

    private void Link(Entry child, Entry parent, AttributionQuality quality) =>
        Update(child, child.Info with { ParentKey = parent.Info.Key, ParentAttribution = quality });

    private void Add(Entry entry)
    {
        _entries.Add(entry.Info.Key, entry);
        Append(_byProcessId, entry.Info.Key.ProcessId, entry);
        if (entry.Info.SequenceNumber is { } sequence)
        {
            _bySequence[sequence] = entry;
        }
    }

    private void Remove(Entry entry)
    {
        if (!_entries.Remove(entry.Info.Key))
        {
            return;
        }

        Detach(_byProcessId, entry.Info.Key.ProcessId, entry);
        if (entry.Info.SequenceNumber is { } sequence)
        {
            _bySequence.Remove(sequence);
        }

        if (entry.ParentSequence is { } parentSequence)
        {
            Detach(_waitingBySequence, parentSequence, entry);
        }
        else if (entry.Info.ParentProcessId is { } parentId)
        {
            Detach(_waitingByParentId, parentId, entry);
        }
    }

    private void Update(Entry entry, ProcessInfo info)
    {
        if (entry.Info != info)
        {
            entry.Info = info;
            _changed.Add(entry);
        }
    }

    private ProcessInfo[] TakeChanged()
    {
        var result = _changed.Select(entry => entry.Info).ToArray();
        _changed.Clear();
        return result;
    }

    private static void Append<TKey>(Dictionary<TKey, List<Entry>> index, TKey key, Entry entry)
        where TKey : notnull
    {
        if (!index.TryGetValue(key, out var list))
        {
            index[key] = list = [];
        }

        list.Add(entry);
    }

    private static void Detach<TKey>(Dictionary<TKey, List<Entry>> index, TKey key, Entry entry)
        where TKey : notnull
    {
        if (index.TryGetValue(key, out var list) && list.Remove(entry) && list.Count == 0)
        {
            index.Remove(key);
        }
    }

    // Vergleich über die Referenz, der Inhalt ändert sich laufend.
    private sealed class Entry
    {
        public required ProcessInfo Info { get; set; }

        public ulong? ParentSequence { get; set; }

        /// <summary>Zeitstempel des Startereignisses; fehlt bei Prozessen, die nur aus dem Bestand bekannt sind.</summary>
        public DateTime? StartedAt { get; set; }

        public bool InRundown { get; set; }

        public bool Unconfirmed { get; set; }

        public bool ClosedByRundown { get; set; }
    }

    private sealed record PendingCommandLine(DateTime Timestamp, string CommandLine, bool IsRundown, DateTime Received);
}
