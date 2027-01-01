using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Analysis;

/// <summary>
/// Gemerkte Merkmale je Programmkennung, mit eigenem Kontingent neben <see cref="Baseline"/>. Verdrängt wird
/// programmweise, zuerst Programme außerhalb der Programmordner, davon zuerst solche ohne Vorgeschichte und dann die
/// am längsten nicht gesehenen: Eine Flut neuer Programme verdrängt so zuerst sich selbst.
/// </summary>
internal sealed class ProgramMemory
{
    public const int MaxEntries = 50_000;
    public const int MaxOutsidePrograms = 500;
    public const int MaxDestinations = 20;
    public const int MaxUpdates = 31;
    public const int MaxHashes = 20;

    /// <summary>Längere Programmordner werden nicht auf Updates durch geschriebene Dateien beobachtet.</summary>
    public const int MaxFolderLength = 1024;

    /// <summary>Merker „viele Ziele“; kann kein Ziel sein.</summary>
    public const string ManyDestinations = "*";

    private static readonly TimeSpan ReportInterval = TimeSpan.FromHours(1);

    private readonly AnalysisSettings _settings;
    private readonly Dictionary<string, Program> _programs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<string>> _folders = new(StringComparer.Ordinal);
    private readonly HashSet<(string Program, BaselineKind Kind, string Target)> _changed = [];
    private readonly int _maxEntries;
    private int _count;
    private int _outside;

    public ProgramMemory(IEnumerable<BaselineEntry> entries, AnalysisSettings settings, int maxEntries = MaxEntries)
    {
        _settings = settings;
        _maxEntries = maxEntries;
        foreach (var entry in entries)
        {
            if (entry.Kind < BaselineKind.KnownProgram)
            {
                continue;
            }

            var program = Get(entry.Program.ToLowerInvariant());
            program.Seen(entry.LastUtc);
            if (program.Entries.TryAdd((entry.Kind, entry.Target.ToLowerInvariant()), new BaselineTimes(entry.FirstUtc, entry.LastUtc)))
            {
                _count++;
            }
        }

        Limit(null);
    }

    public int Count => _count;

    public bool HasFolders => _folders.Count > 0;

    /// <summary>Länge des längsten Programmordners; tiefere Ordner müssen nicht nachgeschlagen werden.</summary>
    public int LongestFolder { get; private set; }

    /// <summary>Die Programme, deren Programmordner genau dieser ist.</summary>
    public IReadOnlyList<string> ProgramsIn(string folder) => _folders.TryGetValue(folder, out var programs) ? programs : [];

    /// <summary>Wann das Programm zum ersten Mal gesehen wurde.</summary>
    public DateTime? KnownSince(string program) => Find(program, BaselineKind.KnownProgram, "")?.FirstUtc;

    public DateTime? First(string program, BaselineKind kind, string target) => Find(program, kind, target)?.FirstUtc;

    /// <summary>Merkt den Eintrag vor und liefert, wann er zum ersten Mal gesehen wurde.</summary>
    public DateTime Record(string program, BaselineKind kind, string target, DateTime timeUtc)
    {
        var known = Get(program);
        known.Seen(timeUtc);
        var key = (kind, target);
        if (!known.Entries.TryGetValue(key, out var entry))
        {
            if (Capacity(kind) is { } capacity)
            {
                Trim(program, known, kind, capacity - 1);
            }

            known.Entries.Add(key, new BaselineTimes(timeUtc, timeUtc));
            _changed.Add((program, kind, target));
            _count++;
            Limit(program);
            return timeUtc;
        }

        if (timeUtc < entry.FirstUtc)
        {
            entry.FirstUtc = timeUtc;
            _changed.Add((program, kind, target));
        }

        if (timeUtc > entry.LastUtc)
        {
            entry.LastUtc = timeUtc;
            if (timeUtc - entry.ReportedUtc >= ReportInterval)
            {
                _changed.Add((program, kind, target));
            }
        }

        return entry.FirstUtc;
    }

    /// <summary>
    /// Die Programmdatei mit diesem Hash wurde gesehen. Ein neuer Hash eines Programms, von dem schon einer
    /// bekannt ist, ist ein Update.
    /// </summary>
    public void RecordFile(string program, string hash, DateTime timeUtc)
    {
        var target = hash.ToLowerInvariant();
        var changed = _programs.TryGetValue(program, out var known)
            && !known.Entries.ContainsKey((BaselineKind.ProgramFile, target))
            && known.Entries.Keys.Any(key => key.Kind == BaselineKind.ProgramFile);
        Record(program, BaselineKind.ProgramFile, target, timeUtc);
        if (changed)
        {
            RecordUpdate(program, timeUtc);
        }
    }

    public void RecordUpdate(string program, DateTime timeUtc) => Record(
        program, BaselineKind.ProgramUpdate, timeUtc.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), timeUtc);

    /// <summary>
    /// Merkt ein Ziel. <see langword="null"/>, wenn das Programm schon zu viele Ziele hat und dieses nicht darunter
    /// ist; dann zählt nur der Merker <see cref="ManyDestinations"/>.
    /// </summary>
    public DateTime? RecordDestination(string program, string target, DateTime timeUtc)
    {
        if (Find(program, BaselineKind.ProgramDestination, ManyDestinations) is not null)
        {
            Record(program, BaselineKind.ProgramDestination, ManyDestinations, timeUtc);
            return Find(program, BaselineKind.ProgramDestination, target) is null
                ? null
                : Record(program, BaselineKind.ProgramDestination, target, timeUtc);
        }

        var first = Record(program, BaselineKind.ProgramDestination, target, timeUtc);
        if (_programs[program].Entries.Keys.Count(key => key.Kind == BaselineKind.ProgramDestination) < MaxDestinations)
        {
            return first;
        }

        // Der Merker braucht selbst einen Platz.
        Trim(program, _programs[program], BaselineKind.ProgramDestination, MaxDestinations - 1);
        Record(program, BaselineKind.ProgramDestination, ManyDestinations, timeUtc);
        return null;
    }

    /// <summary>Die gemerkten Updates, je Tag der früheste Zeitpunkt.</summary>
    public IEnumerable<DateTime> Updates(string program) => _programs.TryGetValue(program, out var known)
        ? known.Entries.Where(entry => entry.Key.Kind == BaselineKind.ProgramUpdate).Select(entry => entry.Value.FirstUtc)
        : [];

    public IReadOnlyList<BaselineEntry> Take()
    {
        var taken = new List<BaselineEntry>(_changed.Count);
        foreach (var (program, kind, target) in _changed)
        {
            if (Find(program, kind, target) is not { } entry)
            {
                continue;
            }

            entry.ReportedUtc = entry.LastUtc;
            taken.Add(new BaselineEntry(kind, program, target, entry.FirstUtc, entry.LastUtc));
        }

        _changed.Clear();
        return taken;
    }

    private static int? Capacity(BaselineKind kind) => kind switch
    {
        BaselineKind.ProgramFile => MaxHashes,
        BaselineKind.ProgramUpdate => MaxUpdates,
        BaselineKind.ProgramDestination => MaxDestinations,
        _ => null,
    };

    private BaselineTimes? Find(string program, BaselineKind kind, string target) =>
        _programs.TryGetValue(program, out var known) && known.Entries.TryGetValue((kind, target), out var entry) ? entry : null;

    // Behält je Art höchstens so viele; die am längsten nicht gesehenen gehen.
    private void Trim(string name, Program program, BaselineKind kind, int keep)
    {
        var excess = program.Entries.Where(entry => entry.Key.Kind == kind && entry.Key.Target != ManyDestinations)
            .OrderByDescending(entry => entry.Value.LastUtc)
            .Skip(keep)
            .Select(entry => entry.Key)
            .ToArray();
        foreach (var key in excess)
        {
            program.Entries.Remove(key);
            _changed.Remove((name, key.Kind, key.Target));
            _count--;
        }
    }

    private Program Get(string name)
    {
        if (_programs.TryGetValue(name, out var program))
        {
            return program;
        }

        var folder = ProgramPath.Folder(name);
        var inside = _settings.ProgramDirectories.Any(directory => ProgramClassifier.IsUnder(name, directory));
        _programs.Add(name, program = new Program(inside));
        _outside += inside ? 0 : 1;
        if (folder.Length <= MaxFolderLength && !ProgramPath.IsShared(folder, _settings))
        {
            LongestFolder = Math.Max(LongestFolder, folder.Length);
            if (!_folders.TryGetValue(folder, out var programs))
            {
                _folders[folder] = programs = [];
            }

            programs.Add(name);
        }

        return program;
    }

    private void Limit(string? keep)
    {
        if (_outside > MaxOutsidePrograms)
        {
            foreach (var name in Oldest(keep, inside: false).Take(_outside - MaxOutsidePrograms).ToArray())
            {
                Remove(name);
            }
        }

        if (_count <= _maxEntries)
        {
            return;
        }

        // Gesammelt verdrängen, damit nicht jeder neue Eintrag alle Programme sortiert.
        var target = _maxEntries - (_maxEntries / 10);
        foreach (var name in Oldest(keep, inside: false).Concat(Oldest(keep, inside: true)).ToArray())
        {
            if (_count <= target)
            {
                return;
            }

            Remove(name);
        }
    }

    private IEnumerable<string> Oldest(string? keep, bool inside) => _programs
        .Where(program => program.Value.Inside == inside && program.Key != keep)
        .OrderBy(program => program.Value.HasHistory)
        .ThenBy(program => program.Value.LastUtc)
        .Select(program => program.Key);

    private void Remove(string name)
    {
        if (!_programs.Remove(name, out var program))
        {
            return;
        }

        _count -= program.Entries.Count;
        _outside -= program.Inside ? 0 : 1;
        foreach (var (kind, target) in program.Entries.Keys)
        {
            _changed.Remove((name, kind, target));
        }

        var folder = ProgramPath.Folder(name);
        if (_folders.TryGetValue(folder, out var programs) && programs.Remove(name) && programs.Count == 0)
        {
            _folders.Remove(folder);
        }
    }

    private sealed class Program(bool inside)
    {
        public bool Inside { get; } = inside;

        public DateTime LastUtc { get; private set; }

        /// <summary>Schon so lange bekannt, dass es nach einem Update verglichen würde.</summary>
        public bool HasHistory => Entries.TryGetValue((BaselineKind.KnownProgram, ""), out var known)
            && LastUtc - known.FirstUtc >= ProgramComparison.KnownBefore;

        public Dictionary<(BaselineKind Kind, string Target), BaselineTimes> Entries { get; } = [];

        public void Seen(DateTime timeUtc) => LastUtc = timeUtc > LastUtc ? timeUtc : LastUtc;
    }
}
