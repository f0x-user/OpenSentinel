using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>Ausgelesene Computerdaten und kurz danach geschriebene Datendateien.</summary>
internal static class SystemDataRules
{
    public const int MinKinds = 4;

    private static readonly TimeSpan KindSpan = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan StoreSpan = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Ein Zugriff, der zählt. <paramref name="Process"/> ist der handelnde Prozess, bei einem Auskunftsprogramm
    /// der, der es gestartet hat.
    /// </summary>
    internal sealed record Access(
        ProcessBehavior Process, SystemDataKind Kind, string Source, DateTime FirstUtc, DateTime LastUtc,
        AttributionQuality Attribution, bool FromTool);

    /// <summary>
    /// Die Zugriffe eines Vorgangs. Geschützte Programme zählen nur als Auskunftsprogramme, die der Vorgang
    /// gestartet hat.
    /// </summary>
    public static IEnumerable<Access> Accesses(Operation operation)
    {
        Dictionary<ProcessKey, ProcessBehavior>? members = null;
        foreach (var member in operation.Members)
        {
            ProcessBehavior? starter = null;
            var kinds = Kinds(member);
            if (kinds.Count > 0 && member.Info?.ParentKey is { } parent)
            {
                members ??= operation.Members.ToDictionary(m => m.Key);
                members.TryGetValue(parent, out starter);
            }

            if (member.Role != ProgramRole.Protected || starter is not null)
            {
                var actor = starter ?? member;
                foreach (var (source, fact) in member.SystemData)
                {
                    yield return new Access(actor, fact.Kind, source, fact.FirstUtc, fact.LastUtc, fact.Attribution, false);
                }
            }

            if (starter is null)
            {
                continue;
            }

            var started = member.Key.CreatedUtc;
            foreach (var kind in kinds)
            {
                yield return new Access(
                    starter, kind, $"Programm: {member.ToolName}", started, started, member.Info!.ParentAttribution, true);
            }
        }
    }

    public static IReadOnlyList<SystemDataKind> Kinds(ProcessBehavior process) =>
        SystemDataClassifier.Tool(process.ToolName, process.Info?.CommandLine);

    public static void Apply(RuleContext context)
    {
        var accesses = Accesses(context.Operation)
            .Where(access => access.LastUtc >= context.WindowStartUtc)
            .OrderBy(access => access.FirstUtc)
            .ThenBy(access => access.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(access => access.Kind)
            .ToArray();
        var reached = Reached(accesses);
        if (reached.Count == 0)
        {
            return;
        }

        var kinds = accesses.Select(access => access.Kind).Distinct().Order().Select(SystemDataClassifier.Name);
        var sources = accesses.Select(access => access.Source).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        context.Add(new Finding(
            IndicatorKind.SystemProfiling, reached[0].Process, reached[0].TimeUtc, accesses.Max(access => access.LastUtc),
            $"Computerdaten ausgelesen: {string.Join(", ", kinds)}.")
        {
            // Beim Auskunftsprogramm ist nur der Start beobachtet, nicht das Lesen.
            Kind = accesses.Any(access => access.FromTool) ? StatementKind.Inference : StatementKind.Observation,
            Files = Sources(accesses),
            FileCount = sources,
            Attribution = accesses.Min(access => access.Attribution),
        });

        Stored(context, [.. reached.Select(entry => entry.TimeUtc).Distinct()], accesses.Min(access => access.Attribution));
    }

    // Zeitpunkte, zu denen in den letzten zwei Minuten genug verschiedene Arten gelesen wurden.
    private static List<(ProcessBehavior Process, DateTime TimeUtc)> Reached(Access[] accesses)
    {
        // Erster und letzter Zugriff, damit auch ein erneutes Auslesen zählt.
        var events = accesses
            .SelectMany(access => new[] { (Time: access.FirstUtc, Access: access), (Time: access.LastUtc, Access: access) })
            .OrderBy(e => e.Time)
            .ToArray();
        var inSpan = new Dictionary<SystemDataKind, int>();
        var reached = new List<(ProcessBehavior, DateTime)>();
        var left = 0;
        foreach (var (time, access) in events)
        {
            inSpan[access.Kind] = inSpan.GetValueOrDefault(access.Kind) + 1;
            while (time - events[left].Time > KindSpan)
            {
                var kind = events[left++].Access.Kind;
                if (--inSpan[kind] == 0)
                {
                    inSpan.Remove(kind);
                }
            }

            if (inSpan.Count >= MinKinds)
            {
                reached.Add((access.Process, time));
            }
        }

        return reached;
    }

    // Erst je Art eine Fundstelle, damit in den Beispielen keine Art fehlt.
    private static IReadOnlyList<string> Sources(Access[] accesses)
    {
        var first = accesses.GroupBy(access => access.Kind).Select(group => group.First().Source);
        return
        [
            .. first.Concat(accesses.Select(access => access.Source))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(Finding.MaxFiles)
                .Order(StringComparer.OrdinalIgnoreCase),
        ];
    }

    // Ob ein Zeitpunkt höchstens fünf Minuten vor und nicht nach dem Schreiben liegt. Die Zeitpunkte sind geordnet.
    private static bool IsNear(DateTime[] reached, DataWrite write)
    {
        var index = Array.BinarySearch(reached, write.FirstUtc - StoreSpan);
        index = index < 0 ? ~index : index;
        return index < reached.Length && reached[index] <= write.LastUtc;
    }

    private static void Stored(RuleContext context, DateTime[] reached, AttributionQuality attribution)
    {
        var written = context.Members
            .SelectMany(member => member.DataFiles.Select(file => (Process: member, Path: file.Key, Write: file.Value)))
            // Die letzte Schreibzeit zählt: Die Datei kann schon vorher angelegt worden sein.
            .Where(file => file.Write.LastUtc >= context.WindowStartUtc
                && IsNear(reached, file.Write))
            .OrderBy(file => file.Write.FirstUtc)
            .ThenBy(file => file.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (written.Length == 0)
        {
            return;
        }

        var (writer, _, first) = written[0];
        if (Kinds(writer).Count > 0 && context.Parent(writer) is { } starter && context.Members.Contains(starter))
        {
            writer = starter;
        }

        var after = reached.Min();
        context.Add(new Finding(
            IndicatorKind.SystemDataStored, writer, first.FirstUtc > after ? first.FirstUtc : after,
            written.Max(file => file.Write.LastUtc),
            "Kurz nach dem Auslesen wurden Datendateien geschrieben; vermutlich stehen die Angaben darin. "
            + "Den Inhalt sieht OpenSentinel nicht.")
        {
            Kind = StatementKind.Inference,
            Files = Finding.Examples(written.Select(file => file.Path)),
            FileCount = written.Length,
            Bytes = written.Sum(file => file.Write.Bytes),
            Attribution = ProcessBehavior.Weakest(attribution, written.Min(file => file.Write.Attribution)),
        });
    }
}
