using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Analysis;

/// <summary>Was schon gesehen wurde. Begrenzt; bei Überlauf fallen die am längsten nicht gesehenen Einträge weg.</summary>
internal sealed class Baseline
{
    public static readonly TimeSpan Learning = TimeSpan.FromHours(24);
    public const int MaxEntries = 50_000;

    private static readonly TimeSpan ReportInterval = TimeSpan.FromHours(1);

    private readonly Dictionary<Key, BaselineTimes> _entries = [];
    private readonly Dictionary<string, DateTime> _programs = [];
    private readonly HashSet<Key> _changed = [];
    private readonly DateTime _startUtc;

    public Baseline(IEnumerable<BaselineEntry> entries, DateTime startUtc)
    {
        DateTime? start = null;
        foreach (var entry in entries)
        {
            if (entry.Kind == BaselineKind.Start)
            {
                start = start is null || entry.FirstUtc < start ? entry.FirstUtc : start;
                continue;
            }

            // Die Merkmale je Programm verwaltet ProgramMemory mit eigenem Kontingent.
            if (entry.Kind >= BaselineKind.KnownProgram)
            {
                continue;
            }

            var key = new Key(entry.Kind, entry.Program.ToLowerInvariant(), entry.Target.ToLowerInvariant());
            _entries[key] = new BaselineTimes(entry.FirstUtc, entry.LastUtc);
            Index(key, entry.FirstUtc);
        }

        _startUtc = start ?? startUtc;
        if (start is null)
        {
            var key = new Key(BaselineKind.Start, "", "");
            _entries[key] = new BaselineTimes(startUtc, startUtc);
            _changed.Add(key);
        }
    }

    public bool IsLearningOver(DateTime nowUtc) => nowUtc - _startUtc >= Learning;

    /// <summary>Merkt den Eintrag vor und liefert, wann er zum ersten Mal gesehen wurde.</summary>
    public DateTime Record(BaselineKind kind, string program, string target, DateTime timeUtc)
    {
        var key = new Key(kind, program.ToLowerInvariant(), target.ToLowerInvariant());
        if (!_entries.TryGetValue(key, out var entry))
        {
            if (_entries.Count >= MaxEntries)
            {
                Evict();
            }

            _entries.Add(key, new BaselineTimes(timeUtc, timeUtc));
            _changed.Add(key);
            Index(key, timeUtc);
            return timeUtc;
        }

        if (timeUtc < entry.FirstUtc)
        {
            entry.FirstUtc = timeUtc;
            _changed.Add(key);
            Index(key, timeUtc);
        }

        if (timeUtc > entry.LastUtc)
        {
            entry.LastUtc = timeUtc;
            if (timeUtc - entry.ReportedUtc >= ReportInterval)
            {
                _changed.Add(key);
            }
        }

        return entry.FirstUtc;
    }

    /// <summary>Wann diese Programmdatei und wann der Pfad überhaupt zuerst gesehen wurde.</summary>
    public (DateTime Hash, DateTime Path)? Program(string path, string hash)
    {
        var program = path.ToLowerInvariant();
        return _entries.TryGetValue(new Key(BaselineKind.Program, program, hash.ToLowerInvariant()), out var entry)
            ? (entry.FirstUtc, _programs[program])
            : null;
    }

    public IReadOnlyList<BaselineEntry> Take()
    {
        var taken = new List<BaselineEntry>(_changed.Count);
        foreach (var key in _changed)
        {
            var entry = _entries[key];
            entry.ReportedUtc = entry.LastUtc;
            taken.Add(new BaselineEntry(key.Kind, key.Program, key.Target, entry.FirstUtc, entry.LastUtc));
        }

        _changed.Clear();
        return taken;
    }

    private void Index(Key key, DateTime firstUtc)
    {
        if (key.Kind == BaselineKind.Program && (!_programs.TryGetValue(key.Program, out var known) || firstUtc < known))
        {
            _programs[key.Program] = firstUtc;
        }
    }

    private void Evict()
    {
        var oldest = _entries.Where(entry => entry.Key.Kind != BaselineKind.Start)
            .OrderBy(entry => entry.Value.LastUtc)
            .Take(MaxEntries / 10)
            .Select(entry => entry.Key)
            .ToArray();
        foreach (var key in oldest)
        {
            _entries.Remove(key);
            _changed.Remove(key);
        }

        _programs.Clear();
        foreach (var (key, entry) in _entries)
        {
            Index(key, entry.FirstUtc);
        }
    }

    private readonly record struct Key(BaselineKind Kind, string Program, string Target);
}

/// <summary>Zeiten eines gemerkten Eintrags und der zuletzt gemeldete Stand.</summary>
internal sealed class BaselineTimes(DateTime firstUtc, DateTime lastUtc)
{
    public DateTime FirstUtc { get; set; } = firstUtc;

    public DateTime LastUtc { get; set; } = lastUtc;

    public DateTime ReportedUtc { get; set; } = lastUtc;
}
