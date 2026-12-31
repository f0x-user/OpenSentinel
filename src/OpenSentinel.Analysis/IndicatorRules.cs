using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Analysis;

/// <summary>Was die Regeln für einen Vorgang brauchen.</summary>
internal sealed class RuleContext(
    Operation operation,
    AnalysisSettings settings,
    Baseline baseline,
    IReadOnlyDictionary<Core.Processes.ProcessKey, ProcessBehavior> processes,
    DateTime startUtc,
    DateTime nowUtc,
    DateTime windowStartUtc)
{
    public Operation Operation => operation;

    public AnalysisSettings Settings => settings;

    public Baseline Baseline => baseline;

    public DateTime StartUtc => startUtc;

    public DateTime NowUtc => nowUtc;

    public DateTime WindowStartUtc => windowStartUtc;

    public Dictionary<IndicatorKind, Finding> Findings { get; } = [];

    public IEnumerable<ProcessBehavior> Members => operation.Members;

    public bool OnlyProtected => Members.All(member => member.Role == ProgramRole.Protected);

    public bool OnlyTrusted => Members.All(member => member.Role is ProgramRole.Protected or ProgramRole.Trusted);

    public ProcessBehavior? Parent(ProcessBehavior process) =>
        process.Info?.ParentKey is { } key && processes.TryGetValue(key, out var parent) ? parent : null;

    public void Add(Finding finding) => Findings[finding.Indicator] = finding;
}

/// <summary>Wendet alle Merkmale auf einen Vorgang an.</summary>
internal static class IndicatorRules
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    public static RuleContext Evaluate(
        Operation operation,
        AnalysisSettings settings,
        Baseline baseline,
        IReadOnlyDictionary<Core.Processes.ProcessKey, ProcessBehavior> processes,
        DateTime startUtc,
        DateTime nowUtc)
    {
        var context = new RuleContext(operation, settings, baseline, processes, startUtc, nowUtc, WindowStart(operation));

        // Die Reihenfolge zählt: Zugangsdaten hängen von den Ausführungsmerkmalen ab, Netzmerkmale von den Daten.
        ExecutionRules.Apply(context);
        DataRules.Apply(context);
        SystemDataRules.Apply(context);
        NetworkRules.Apply(context);
        ExecutionRules.ApplyChanges(context);
        ExecutionRules.DropUnsupported(context);
        ProgramRules.Apply(context);
        return context;
    }

    /// <summary>Beginn des Fensters vor der jüngsten verhaltensbezogenen Beobachtung.</summary>
    private static DateTime WindowStart(Operation operation)
    {
        // Von den geschriebenen Dateien zählt keine: Geschrieben wird ständig.
        var latest = SystemDataRules.Accesses(operation).Select(access => access.LastUtc).DefaultIfEmpty(DateTime.MinValue).Max();
        foreach (var member in operation.Members)
        {
            var times = member.Personal.Values.Concat(member.Credentials.Values).Concat(member.ReadArchives.Values)
                .Select(read => read.LastUtc)
                .Concat(member.WrittenArchives.Values.Select(archive => archive.LastUtc))
                .Concat(member.Traffic.Select(traffic => traffic.ToUtc))
                .Concat(member.Contacts.Values.Select(contact => contact.LastUtc))
                .Concat(member.Autostart.Concat(member.Security).Concat(member.SystemNamedModules).Concat(member.UserModules)
                    .Select(change => change.TimeUtc));
            if (ExecutionRules.IsExecutionCandidate(member))
            {
                times = times.Append(member.Key.CreatedUtc);
            }

            foreach (var time in times)
            {
                latest = time > latest ? time : latest;
            }
        }

        return latest == DateTime.MinValue ? latest : latest - Window;
    }
}

/// <summary>Merkmale der beteiligten Programme; sie gelten zeitlos.</summary>
internal static class ProgramRules
{
    public static void Apply(RuleContext context)
    {
        // Bevorzugt der Prozess, der selbst etwas getan hat.
        var active = context.Findings.Values.Select(finding => finding.Process).ToHashSet();
        var members = context.Members.OrderByDescending(active.Contains).ToArray();

        if (members.FirstOrDefault(member => member.Role == ProgramRole.Unfamiliar) is { } unfamiliar)
        {
            var (text, kind) = unfamiliar.Info!.Inspection!.SignatureStatus switch
            {
                Core.Processes.SignatureStatus.NotSigned => ("Das Programm ist nicht signiert.", StatementKind.Observation),
                Core.Processes.SignatureStatus.Invalid => ("Die Signatur des Programms ist ungültig.", StatementKind.Observation),
                _ => ("Die Signatur des Programms konnte nicht geprüft werden.", StatementKind.Inference),
            };
            Add(context, IndicatorKind.UnfamiliarProgram, unfamiliar, text, kind);
        }

        if (!context.Baseline.IsLearningOver(context.NowUtc))
        {
            return;
        }

        foreach (var member in members)
        {
            // Werkzeuge sind signiert oder geschützt; nach jedem Windows-Update wären sie sonst „geändert“.
            if (member.Role is ProgramRole.Protected or ProgramRole.Tool
                || member.Info is not { ImagePath: { } path, Inspection.Sha256: { } hash }
                || context.Baseline.Program(path, hash) is not { } seen
                || context.NowUtc - seen.Hash >= Baseline.Learning)
            {
                continue;
            }

            if (seen.Path < seen.Hash)
            {
                Add(context, IndicatorKind.ChangedProgram, member,
                    "Seit weniger als 24 Stunden bekannt, seit einer Aktualisierung/Änderung der Programmdatei.", StatementKind.Inference);
            }
            else
            {
                Add(context, IndicatorKind.NewProgram, member,
                    "Das Programm ist seit weniger als 24 Stunden bekannt.", StatementKind.Inference);
            }
        }
    }

    private static void Add(RuleContext context, IndicatorKind indicator, ProcessBehavior process, string text, StatementKind kind)
    {
        if (!context.Findings.ContainsKey(indicator))
        {
            context.Add(new Finding(indicator, process, process.Key.CreatedUtc, process.Key.CreatedUtc, text) { Kind = kind });
        }
    }
}
