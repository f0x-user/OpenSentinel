using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Vergleicht je Programm das Verhalten vor und nach einem Update. Läuft neben der Bewertung je Vorgang: Auch
/// installierte und gültig signierte Programme bekommen so eine Warnung, höchstens „mittel“.
/// </summary>
internal sealed class ProgramComparison(
    AnalysisSettings settings,
    IEnumerable<BaselineEntry> baseline,
    DateTime startUtc,
    IReadOnlyDictionary<ProcessKey, ProcessBehavior> processes,
    IReadOnlyDictionary<ProcessKey, HashSet<ProcessKey>> children,
    Func<Guid, Alert?>? stored)
{
    public const string InformationPrefix = "OpenSentinel.Program.Information|";
    public const string UpdatePrefix = "OpenSentinel.Program.Update|";

    public static readonly TimeSpan NewFor = TimeSpan.FromHours(24);
    public static readonly TimeSpan KnownBefore = TimeSpan.FromHours(24);
    public static readonly TimeSpan UpdateAge = TimeSpan.FromDays(30);

    private readonly Dictionary<string, HashSet<ProcessKey>> _index = new(StringComparer.Ordinal);
    private readonly HashSet<string> _retry = new(StringComparer.Ordinal);
    private readonly ProgramLedger _ledger = new(stored);

    public ProgramMemory Memory { get; } = new(baseline, settings);

    /// <summary>Ein Prozess ist neu oder seine Angaben und Einordnung haben sich geändert.</summary>
    public void Observe(ProcessBehavior process)
    {
        var path = process.Info?.ImagePath;
        var key = path is not null && (IsCompared(process) || IsWindows(process)) ? ProgramPath.Key(path) : null;
        if (key != process.ProgramKey)
        {
            Remove(process);
            process.ProgramKey = key;
            if (key is not null)
            {
                if (!_index.TryGetValue(key, out var known))
                {
                    _index[key] = known = [];
                }

                known.Add(process.Key);
            }
        }

        if (key is null || !IsCompared(process))
        {
            return;
        }

        var seen = process.Key.CreatedUtc > startUtc ? process.Key.CreatedUtc : startUtc;
        Memory.Record(key, BaselineKind.KnownProgram, "", seen);
        if (process.Info!.Inspection?.Sha256 is { } hash)
        {
            Memory.RecordFile(key, hash, seen);
        }
    }

    public void Remove(ProcessBehavior process)
    {
        if (process.ProgramKey is { } key && _index.TryGetValue(key, out var known) && known.Remove(process.Key) && known.Count == 0)
        {
            _index.Remove(key);
        }

        process.ProgramKey = null;
    }

    /// <summary>Geschriebene oder umbenannte Dateien. Zehntausende je Sekunde: Zuerst zählt die Endung.</summary>
    public void ObserveWrite(string path, string newPath, bool written, bool renamed, DateTime timeUtc)
    {
        if (written && ProgramPath.IsProgramFile(path))
        {
            Update(path, timeUtc);
        }

        if (renamed && ProgramPath.IsProgramFile(newPath))
        {
            Update(newPath, timeUtc);
        }
    }

    /// <summary>Bewertet jedes Programm mit geänderten Prozessen einmal.</summary>
    /// <param name="reported">Die Stufe der Warnung, die es schon zum Vorgang eines Prozesses gibt.</param>
    public IReadOnlyList<Alert> Evaluate(
        IEnumerable<ProcessKey> dirty, IReadOnlyList<MonitoringGap> gaps, DateTime nowUtc,
        Func<ProcessBehavior, RiskLevel?> reported, Action<Exception> failed)
    {
        var programs = new SortedSet<string>(_retry, StringComparer.Ordinal);
        _retry.Clear();
        foreach (var key in dirty)
        {
            if (processes.TryGetValue(key, out var process) && Host(process)?.ProgramKey is { } program)
            {
                programs.Add(program);
            }
        }

        var alerts = new List<Alert>();
        foreach (var program in programs)
        {
            try
            {
                if (Evaluate(program, gaps, nowUtc, reported) is { } alert)
                {
                    alerts.Add(alert);
                }
            }
            catch (Exception exception)
            {
                // Ein einzelnes Programm darf die Bewertung der übrigen nicht verhindern. Der nächste Lauf versucht es
                // erneut, auch ohne neue Aktivität: Der Fehler kann vom Lesen der Datenbank kommen.
                _retry.Add(program);
                failed(exception);
            }
        }

        return alerts;
    }

    public IEnumerable<Alert> Due(DateTime nowUtc, bool force) => _ledger.Due(nowUtc, force);

    private void Update(string path, DateTime timeUtc)
    {
        if (!Memory.HasFolders)
        {
            return;
        }

        // Tiefer als der längste Programmordner kann keiner liegen; das begrenzt den Aufwand bei sehr langen Pfaden.
        var key = ProgramPath.Key(path);
        var start = key.Length > Memory.LongestFolder + 1 ? key[..(Memory.LongestFolder + 1)] : key;
        for (var folder = ProgramPath.Folder(start); folder.Length > 0; folder = ProgramPath.Folder(folder))
        {
            // Merken kann andere Programme verdrängen und damit die Liste ändern.
            foreach (var program in Memory.ProgramsIn(folder).ToArray())
            {
                Memory.RecordUpdate(program, timeUtc);
            }
        }
    }

    // Programme in den Programmordnern und gültig signierte oder freigegebene an anderen Orten.
    private bool IsCompared(ProcessBehavior process) => process.Info?.ImagePath is { } path && process.Role switch
    {
        ProgramRole.Trusted => true,
        ProgramRole.Protected => !ProgramClassifier.IsUnder(path, settings.WindowsDirectory)
            && settings.ProgramDirectories.Any(directory => ProgramClassifier.IsUnder(path, directory)),
        _ => false,
    };

    private bool IsWindows(ProcessBehavior process) => process.Role == ProgramRole.Protected
        && process.Info?.ImagePath is { } path && ProgramClassifier.IsUnder(path, settings.WindowsDirectory);

    private ProcessBehavior? Parent(ProcessBehavior process) =>
        process.Info?.ParentKey is { } key && processes.TryGetValue(key, out var parent) ? parent : null;

    private static bool IsHelper(ProcessBehavior process) =>
        process.Role == ProgramRole.Tool || SystemDataRules.Kinds(process).Count > 0;

    // Für welchen Prozess die Fakten zählen: Auskunftsprogramme und Werkzeuge für das nächste installierte Programm
    // darüber. Ohne ein solches bleibt ein Programm von Windows für sich.
    private ProcessBehavior? Host(ProcessBehavior process)
    {
        if (IsCompared(process) || !IsHelper(process))
        {
            return process;
        }

        var parent = Parent(process);
        for (var depth = 0; parent is not null && depth < OperationBuilder.MaxDepth; depth++)
        {
            if (parent.Role != ProgramRole.Tool)
            {
                return IsCompared(parent) ? parent : process;
            }

            parent = Parent(parent);
        }

        return process;
    }

    // Eigene Zugriffe und die der Auskunftsprogramme, die der Prozess auch über Werkzeuge gestartet hat.
    private IEnumerable<SystemDataRules.Access> Accesses(ProcessBehavior process)
    {
        foreach (var (source, fact) in process.SystemData)
        {
            yield return new(process, fact.Kind, source, fact.FirstUtc, fact.LastUtc, fact.Attribution, false);
        }

        if (!IsCompared(process))
        {
            yield break;
        }

        var pending = new Queue<(ProcessBehavior Process, int Depth)>([(process, 0)]);
        var visited = new HashSet<ProcessKey> { process.Key };
        while (pending.TryDequeue(out var current))
        {
            if (current.Depth >= OperationBuilder.MaxDepth || !children.TryGetValue(current.Process.Key, out var keys))
            {
                continue;
            }

            foreach (var key in keys)
            {
                if (!visited.Add(key) || !processes.TryGetValue(key, out var child) || IsCompared(child) || !IsHelper(child))
                {
                    continue;
                }

                if (child.Role == ProgramRole.Tool)
                {
                    pending.Enqueue((child, current.Depth + 1));
                }

                var kinds = SystemDataRules.Kinds(child);
                if (kinds.Count == 0)
                {
                    continue;
                }

                foreach (var (source, fact) in child.SystemData)
                {
                    yield return new(process, fact.Kind, source, fact.FirstUtc, fact.LastUtc, fact.Attribution, false);
                }

                var started = child.Key.CreatedUtc;
                foreach (var kind in kinds)
                {
                    yield return new(
                        process, kind, $"{DisplayText.ProgramSource}{child.ToolName}", started, started, child.Info!.ParentAttribution, true);
                }
            }
        }
    }

    private Alert? Evaluate(
        string program, IReadOnlyList<MonitoringGap> gaps, DateTime nowUtc, Func<ProcessBehavior, RiskLevel?> reported)
    {
        if (!_index.TryGetValue(program, out var keys))
        {
            return null;
        }

        var own = keys.Select(key => processes.GetValueOrDefault(key))
            .OfType<ProcessBehavior>()
            .Where(process => Host(process) == process)
            .OrderBy(process => process.Key.CreatedUtc)
            .ThenBy(process => process.Key.ProcessId)
            .ToArray();
        if (own.Length == 0)
        {
            return null;
        }

        var facts = Facts(own);
        if (facts is null)
        {
            return null;
        }

        var windows = IsWindows(own[0]);
        var rated = Rate(program, own, facts, nowUtc);
        var profiling = facts.Reached.Count > 0;
        var afterKinds = rated.Kinds.Where(kind => kind.Update is not null).ToArray();
        var newKinds = rated.Kinds.Where(kind => kind.IsNew).ToArray();
        var kindsAfter = profiling && afterKinds.Length >= 2;
        var credentialsAfter = rated.Credentials?.Update is not null;
        var filesAfter = rated.Files?.Update is not null;
        var medium = kindsAfter || credentialsAfter || (filesAfter && rated.Destinations.Count > 0);
        var noComparison = profiling && newKinds.Length >= 2 && afterKinds.Length == 0;
        var low = !medium && (rated.Destinations.Count > 0 || filesAfter || noComparison);
        if (!(medium || low || profiling || facts.Credentials.Length > 0 || facts.Many is not null))
        {
            return null;
        }

        var level = medium ? RiskLevel.Medium : low ? RiskLevel.Low : RiskLevel.Information;
        DateTime? update = new[] { rated.Credentials?.Update, rated.Files?.Update }
            .Concat(kindsAfter ? afterKinds.Select(kind => kind.Update) : [])
            .Concat(rated.Destinations.Select(destination => destination.Update))
            .Max();
        var steps = Steps(facts, level == RiskLevel.Information ? [] : rated.Destinations);
        var newest = steps.Max(step => step.Newest);
        var first = steps.Min(step => step.Step.TimeUtc);
        if (level == RiskLevel.Medium && steps.Any(step => step.Step.Attribution == AttributionQuality.Unknown))
        {
            level = RiskLevel.Low;
        }

        var closing = steps.OrderByDescending(step => RiskAssessment.Points(step.Step.Indicator!.Value))
            .ThenByDescending(step => step.Newest)
            .First();
        if (steps.Any(step => reported(step.Process) >= level))
        {
            return null;
        }

        var weaknesses = new List<LocalText>();
        if (steps.Any(step => step.Step.Attribution != AttributionQuality.Exact))
        {
            weaknesses.Add(LocalText.Of("caveat.attribution"));
        }

        if (steps.Any(step => !AlertBuilder.IsChecked(step.Process)))
        {
            weaknesses.Add(LocalText.Of("caveat.unchecked"));
        }

        if (AlertBuilder.HasLossGap(gaps, first, newest))
        {
            weaknesses.Add(AlertBuilder.GapCaveat);
        }

        var confidence = AlertBuilder.FromWeaknesses(weaknesses.Count);
        if (level != RiskLevel.Information)
        {
            weaknesses.Add(LocalText.Of("caveat.program.newFeature"));
        }

        var timeline = steps.Select(step => step.Step).ToList();
        var after = level != RiskLevel.Information && update is not null;
        if (after)
        {
            timeline.Add(new AlertStep(
                update!.Value, StatementKind.Inference, null, 0, null, closing.Process.Program, LocalText.Of("step.program.update"), [], 0,
                null, null, AttributionQuality.Inferred));
        }

        List<LocalText> reason = [];
        if (level == RiskLevel.Information)
        {
            reason.Add(LocalText.Of(windows ? "reason.program.windows" : "reason.program.information"));
        }
        else if (after)
        {
            if (kindsAfter)
            {
                reason.Add(LocalText.Of("reason.program.systemData", Names(afterKinds.Select(kind => kind.Kind))));
            }

            if (credentialsAfter)
            {
                reason.Add(LocalText.Of("reason.program.credentials"));
            }

            if (filesAfter)
            {
                reason.Add(LocalText.Of("reason.program.files"));
            }

            if (rated.Destinations.Count > 0)
            {
                var names = LocalText.List(
                    rated.Destinations.Take(AlertLedger.MaxStepsPerIndicator).Select(destination => LocalText.Literal(destination.Target)));
                reason.Add(rated.Destinations.Count == 1
                    ? LocalText.Of(ProgramLedger.OneDestination, names)
                    : LocalText.Of(ProgramLedger.ManyDestinations, LocalText.Number(rated.Destinations.Count), names));
            }

            reason.Add(LocalText.Of("reason.program.compared"));
        }
        else
        {
            reason.Add(LocalText.Of("reason.program.noComparison", Names(newKinds.Select(kind => kind.Kind))));
        }

        // Ohne Update zählt der Tag, an dem das Neue zuerst auftrat.
        var day = update ?? newKinds.Select(kind => kind.First).DefaultIfEmpty(first).Min();
        var id = level == RiskLevel.Information
            ? Id(InformationPrefix + program)
            : Id($"{UpdatePrefix}{program}|{day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}");
        var alert = new Alert(
            id, nowUtc, first, newest, level, confidence, Score(timeline),
            after ? LocalText.Of("title.programUpdate") : AlertBuilder.Label(closing.Step.Indicator!.Value),
            closing.Process.Key, closing.Process.Program, LocalText.Sentences(reason),
            [.. timeline.OrderBy(step => step.TimeUtc).ThenBy(step => step.Indicator ?? 0)], weaknesses, 1);
        return _ledger.Update(alert, nowUtc);
    }

    public static int Score(IEnumerable<AlertStep> steps) =>
        steps.Select(step => step.Indicator).OfType<IndicatorKind>().Distinct().Sum(RiskAssessment.Points);

    public static Guid Id(string name) => new(SHA256.HashData(Encoding.UTF8.GetBytes(name)).AsSpan(0, 16));

    private static LocalText Names(IEnumerable<SystemDataKind> kinds) => LocalText.List(kinds.Order().Select(SystemDataClassifier.Name));

    // Die Fakten aller Prozesse des Programms im Fenster vor der jüngsten Beobachtung. Windows-Programme zählen
    // nur mit Computerdaten.
    private Observed? Facts(ProcessBehavior[] own)
    {
        var windows = IsWindows(own[0]);
        var accesses = own.SelectMany(Accesses).ToArray();
        var personal = windows ? [] : own
            .SelectMany(process => process.Personal.Select(read => (Process: process, Path: read.Key, Read: read.Value)))
            .ToArray();
        var credentials = windows ? [] : own
            .SelectMany(process => process.Credentials.Select(read => (Process: process, Path: read.Key, Read: read.Value)))
            .Where(read => DataRules.IsForeignStore(read.Process, read.Path) == true)
            .ToArray();
        var traffic = windows ? [] : own
            .SelectMany(process => process.Traffic.Where(fact => fact.Sent > 0).Select(fact => (Process: process, Traffic: fact)))
            .ToArray();

        var latest = accesses.Select(access => access.LastUtc)
            .Concat(personal.Select(read => read.Read.LastUtc))
            .Concat(credentials.Select(read => read.Read.LastUtc))
            .Concat(traffic.Select(entry => entry.Traffic.ToUtc))
            .DefaultIfEmpty(DateTime.MinValue)
            .Max();
        if (latest == DateTime.MinValue)
        {
            return null;
        }

        var start = latest - IndicatorRules.Window;
        accesses = [.. accesses.Where(access => access.LastUtc >= start)
            .OrderBy(access => access.FirstUtc)
            .ThenBy(access => access.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(access => access.Kind)];
        personal = [.. personal.Where(read => read.Read.LastUtc >= start)];
        return new Observed(
            accesses,
            SystemDataRules.Reached(accesses),
            personal,
            DataRules.ManyReached(personal),
            [.. credentials.Where(read => read.Read.LastUtc >= start)
                .OrderBy(read => read.Read.FirstUtc)
                .ThenBy(read => read.Path, StringComparer.OrdinalIgnoreCase)],
            [.. traffic.Where(entry => entry.Traffic.ToUtc >= start).OrderBy(entry => entry.Traffic.FromUtc)
                .ThenBy(entry => entry.Traffic.Target, StringComparer.Ordinal)]);
    }

    // Merkt die Merkmale und bestimmt, welche davon neu sind.
    private Rated Rate(string program, ProcessBehavior[] own, Observed facts, DateTime nowUtc)
    {
        if (IsWindows(own[0]))
        {
            return new Rated([], null, null, []);
        }

        Memory.Record(program, BaselineKind.KnownProgram, "", own.Max(process => process.LastSeenUtc));
        var since = Memory.KnownSince(program)!.Value;
        var updates = Memory.Updates(program).Where(update => update - since >= KnownBefore).Order().ToArray();

        Feature Remember(BaselineKind kind, string target, DateTime firstUtc, DateTime lastUtc)
        {
            var first = Memory.Record(program, kind, target, firstUtc);
            Memory.Record(program, kind, target, lastUtc);
            return Judge(first);
        }

        Feature Judge(DateTime first)
        {
            var isNew = nowUtc - first < NewFor;
            var update = isNew ? updates.LastOrDefault(update => update <= first && first - update <= UpdateAge) : default;
            return new Feature(first, isNew, update == default ? null : update);
        }

        var kinds = facts.Accesses.GroupBy(access => access.Kind)
            .Select(group =>
            {
                var feature = Remember(
                    BaselineKind.ProgramSystemData, ((int)group.Key).ToString(CultureInfo.InvariantCulture),
                    group.Min(access => access.FirstUtc), group.Max(access => access.LastUtc));
                return new KindFeature(group.Key, feature.First, feature.IsNew, feature.Update);
            })
            .ToArray();
        var credentials = facts.Credentials.Length == 0 ? null : Remember(
            BaselineKind.ProgramCredentials, "", facts.Credentials[0].Read.FirstUtc,
            facts.Credentials.Max(read => read.Read.LastUtc));
        var files = facts.Many is not { } many ? null : Remember(
            BaselineKind.ProgramPersonalFiles, "", many.TimeUtc, facts.Personal.Max(read => read.Read.LastUtc));

        var destinations = new List<Destination>();
        foreach (var group in facts.Traffic.GroupBy(entry => DestinationName.Shorten(entry.Traffic.Target)))
        {
            var first = Memory.RecordDestination(program, group.Key, group.First().Traffic.FromUtc);
            Memory.RecordDestination(program, group.Key, group.Max(entry => entry.Traffic.ToUtc));
            // Ab zu vielen Zielen zählt, wann es so viele wurden: Nach einem Update ist auch das neu. Sonst ließe sich
            // der Vergleich mit einer Flut von Zielen abschalten.
            first ??= Memory.First(program, BaselineKind.ProgramDestination, ProgramMemory.ManyDestinations);
            if (first is { } seen && Judge(seen).Update is { } update)
            {
                // Bekannt sind Adressen ohne Namen nur gemeinsam; gemeldet wird jede für sich.
                destinations.AddRange(group
                    .GroupBy(entry => DestinationName.ShortenOrAddress(entry.Traffic.Target))
                    .Select(target => new Destination(
                        target.First().Process, target.First().Traffic.Target, update, [.. target.Select(entry => entry.Traffic)])));
            }
        }

        // Die Warnung zeigt nur wenige: Die größte Übertragung soll nicht hinter vielen kleinen verschwinden.
        return new Rated(kinds, credentials, files, [.. destinations.OrderByDescending(destination => destination.Traffic.Sum(fact => fact.Sent))]);
    }

    private static List<Evidence> Steps(Observed facts, IReadOnlyList<Destination> destinations)
    {
        var steps = new List<Evidence>();

        void Add(
            IndicatorKind indicator, ProcessBehavior process, DateTime time, DateTime newest, LocalText text, StatementKind kind,
            AttributionQuality attribution, IReadOnlyList<string> files, int count = 0, string? target = null, long? bytes = null) =>
            steps.Add(new Evidence(process, newest, new AlertStep(
                time, kind, indicator, RiskAssessment.Points(indicator), process.Key, process.Program, text, files, count, target, bytes,
                attribution)));

        if (facts.Reached.Count > 0)
        {
            var accesses = facts.Accesses;
            var (process, time) = facts.Reached[0];
            Add(
                IndicatorKind.SystemProfiling, process, time, accesses.Max(access => access.LastUtc),
                LocalText.Of("step.profiling", Names(accesses.Select(access => access.Kind).Distinct())),
                accesses.Any(access => access.FromTool) ? StatementKind.Inference : StatementKind.Observation,
                accesses.Min(access => access.Attribution), SystemDataRules.Sources(accesses),
                accesses.Select(access => access.Source).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        }

        if (facts.Credentials is { Length: > 0 } credentials)
        {
            var files = credentials.Select(read => read.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            Add(
                IndicatorKind.CredentialAccess, credentials[0].Process, credentials[0].Read.FirstUtc,
                credentials.Max(read => read.Read.LastUtc), LocalText.Of("step.credentials"), StatementKind.Observation,
                credentials.Min(read => read.Read.Attribution), Finding.Examples(files), files.Length);
        }

        if (facts.Many is { } many)
        {
            var files = facts.Personal.Select(read => read.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var id = facts.Personal.Any(read => read.Process.PersonalOverflow > 0) ? "step.manyFilesAtLeast" : "step.manyFiles";
            Add(
                IndicatorKind.ManyPersonalFiles, many.Process, many.TimeUtc, facts.Personal.Max(read => read.Read.LastUtc),
                LocalText.Of(id, LocalText.Literal($"{files.Length}")), StatementKind.Observation,
                facts.Personal.Min(read => read.Read.Attribution), Finding.Examples(files), files.Length);
        }

        foreach (var destination in destinations.Take(ProgramLedger.MaxDestinationSteps))
        {
            Add(
                IndicatorKind.NewDestination, destination.Process, destination.Traffic[0].FromUtc,
                destination.Traffic.Max(fact => fact.ToUtc), LocalText.Of("step.newDestination"), StatementKind.Inference,
                destination.Traffic.Min(fact => fact.Attribution), [], 0, destination.Target,
                destination.Traffic.Sum(fact => fact.Sent));
        }

        return steps;
    }

    private sealed record Observed(
        SystemDataRules.Access[] Accesses,
        List<(ProcessBehavior Process, DateTime TimeUtc)> Reached,
        (ProcessBehavior Process, string Path, ReadFact Read)[] Personal,
        (ProcessBehavior Process, DateTime TimeUtc)? Many,
        (ProcessBehavior Process, string Path, ReadFact Read)[] Credentials,
        (ProcessBehavior Process, TrafficFact Traffic)[] Traffic);

    private record Feature(DateTime First, bool IsNew, DateTime? Update);

    private sealed record KindFeature(SystemDataKind Kind, DateTime First, bool IsNew, DateTime? Update);

    /// <summary>Ein nach einem Update neues Ziel; <paramref name="Target"/> ist der volle Name.</summary>
    private sealed record Destination(ProcessBehavior Process, string Target, DateTime? Update, TrafficFact[] Traffic);

    private sealed record Rated(
        IReadOnlyList<KindFeature> Kinds, Feature? Credentials, Feature? Files, IReadOnlyList<Destination> Destinations);

    private sealed record Evidence(ProcessBehavior Process, DateTime Newest, AlertStep Step);
}
