using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Der neue Stand eines Vorgangs. <see cref="Programs"/> sind Pfad und Hash des Wurzelprogramms und aller
/// auffälligen Programme, das Wurzelprogramm zuerst; leer, solange eines davon nicht geprüft ist.
/// </summary>
internal sealed record Candidate(Alert Alert, IReadOnlyList<string> Programs, DateTime WindowStartUtc);

/// <summary>Baut aus Merkmalen und Einstufung die Warnung.</summary>
internal static class AlertBuilder
{
    /// <summary>Kennung des Satzes, der später hinzugekommene Merkmale nennt.</summary>
    public const string AdditionalId = "reason.additional";

    public static readonly LocalText OrderCaveat = LocalText.Of("caveat.order");
    public static readonly LocalText GapCaveat = LocalText.Of("caveat.gap");

    private const int MaxStarts = 20;

    private static readonly AttackChain[] ChainPriority =
        [AttackChain.DataExfiltration, AttackChain.ProtectionDisabled, AttackChain.Persistence, AttackChain.DocumentExecution];

    public static Candidate Build(RuleContext context, IReadOnlyList<MonitoringGap> gaps, DateTime nowUtc)
    {
        var findings = context.Findings.Values.OrderBy(finding => finding.TimeUtc).ThenBy(finding => finding.Indicator).ToArray();
        var behavior = findings.Where(finding => RiskAssessment.IsBehavior(finding.Indicator)).ToArray();
        var first = behavior.Length > 0 ? behavior.Min(finding => finding.TimeUtc) : context.Operation.Members[0].Key.CreatedUtc;
        var last = behavior.Length > 0 ? behavior.Max(finding => finding.LastUtc) : first;
        var gap = HasLossGap(gaps, first, last);

        var facts = findings.Select(finding => new IndicatorFact(
            finding.Indicator, finding.TimeUtc, finding.LastUtc, finding.Attribution, finding.Process.IsCheckPending)).ToArray();
        var traits = new OperationTraits(
            context.OnlyProtected, context.OnlyTrusted, context.Members.Any(member => member.Role == ProgramRole.Unfamiliar), gap,
            context.Settings.ReportSignedSystemProfiling);
        var assessment = RiskAssessment.Assess(facts, traits);

        var chain = ChainPriority.Where(assessment.Chains.Contains).Cast<AttackChain?>().FirstOrDefault();
        var strongest = behavior.OrderByDescending(finding => RiskAssessment.Points(finding.Indicator))
            .ThenByDescending(finding => finding.LastUtc)
            .FirstOrDefault();
        var closing = chain is null ? strongest : Closing(context, chain.Value) ?? strongest;
        var process = closing?.Process ?? context.Operation.Members[0];

        var (confidence, caveats) = Confidence(context, findings, gap);
        var steps = Steps(context, findings, chain, last);
        var alert = new Alert(
            Guid.NewGuid(), nowUtc, first, last, assessment.Level, confidence, assessment.Score,
            Title(chain, strongest), process.Key, process.Program, Reason(findings, assessment), steps, caveats, 1);

        var root = context.Members.First(member => member.Key == context.Operation.Root);
        string?[] programs = [.. findings.Select(finding => finding.Process).Prepend(root).Select(ProgramId).Distinct()];
        return new Candidate(alert, programs.Contains(null) ? [] : [.. programs.OfType<string>()], context.WindowStartUtc);
    }

    private static string? ProgramId(ProcessBehavior process) =>
        process.Info is { ImagePath: { } path, Inspection.Sha256: { } hash }
            ? $"{path.ToUpperInvariant()}|{hash.ToUpperInvariant()}"
            : null;

    /// <summary>Ob zwischen den beiden Zeitpunkten Ereignisse verloren gingen.</summary>
    public static bool HasLossGap(IReadOnlyList<MonitoringGap> gaps, DateTime firstUtc, DateTime lastUtc) => gaps.Any(gap =>
        // Pakete nutzt die Analyse nicht.
        gap.Source != GapSource.Packets
        && gap.Kind is GapKind.EventsLost or GapKind.EventsDropped or GapKind.SessionEnded or GapKind.ReadError or GapKind.StateEvicted or GapKind.StorageUnavailable
        && gap.TimeUtc <= lastUtc && (gap.EndUtc ?? gap.TimeUtc) >= firstUtc);

    public static Confidence FromWeaknesses(int count) => count switch
    {
        0 => Core.Alerts.Confidence.High,
        1 => Core.Alerts.Confidence.Medium,
        _ => Core.Alerts.Confidence.Low,
    };

    private static Finding? Closing(RuleContext context, AttackChain chain)
    {
        IndicatorKind[] ends = chain switch
        {
            AttackChain.DataExfiltration => [IndicatorKind.UploadAfterRead],
            AttackChain.ProtectionDisabled => [IndicatorKind.UploadAfterRead, IndicatorKind.AutostartChange],
            AttackChain.Persistence => [IndicatorKind.AutostartChange, IndicatorKind.SecurityChange],
            _ => [IndicatorKind.ExternalContactAfterInterpreter],
        };
        return ends.Select(context.Findings.GetValueOrDefault).OfType<Finding>().MaxBy(finding => finding.LastUtc);
    }

    private static (Confidence Confidence, List<LocalText> Caveats) Confidence(RuleContext context, Finding[] findings, bool gap)
    {
        var weaknesses = new List<LocalText>();
        if (findings.Any(finding => finding.Attribution != AttributionQuality.Exact))
        {
            weaknesses.Add(LocalText.Of("caveat.attribution"));
        }

        if (findings.Any(finding => !IsChecked(finding.Process)))
        {
            weaknesses.Add(LocalText.Of("caveat.unchecked"));
        }

        if (findings.Any(finding => finding.Ambiguous))
        {
            weaknesses.Add(OrderCaveat);
        }

        if (gap)
        {
            weaknesses.Add(GapCaveat);
        }

        var confidence = FromWeaknesses(weaknesses.Count);
        if (context.Findings.ContainsKey(IndicatorKind.UploadAfterRead))
        {
            weaknesses.Add(LocalText.Of("caveat.uploadContent"));
        }

        if (context.Findings.ContainsKey(IndicatorKind.SystemDataStored))
        {
            weaknesses.Add(LocalText.Of("caveat.fileContent"));
        }

        if (context.Findings.ContainsKey(IndicatorKind.SecurityChange))
        {
            weaknesses.Add(LocalText.Of("caveat.setValue"));
        }

        if (context.Findings.ContainsKey(IndicatorKind.NoDomain))
        {
            weaknesses.Add(LocalText.Of("caveat.ownResolver"));
        }

        return (confidence, weaknesses);
    }

    internal static bool IsChecked(ProcessBehavior process) => process.Role switch
    {
        ProgramRole.Unknown => false,
        ProgramRole.Unfamiliar or ProgramRole.Trusted => process.Info?.Inspection?.ImageConfirmed == true,
        _ => true,
    };

    private static List<AlertStep> Steps(RuleContext context, Finding[] findings, AttackChain? chain, DateTime last)
    {
        var steps = findings.Select(finding => new AlertStep(
            finding.TimeUtc, finding.Kind, finding.Indicator, RiskAssessment.Points(finding.Indicator), finding.Process.Key,
            finding.Process.Program, finding.Text, finding.Files, finding.FileCount, finding.Target, finding.Bytes,
            finding.Attribution)).ToList();

        var members = context.Members.ToDictionary(member => member.Key);
        var started = new Dictionary<ProcessKey, ProcessBehavior>();
        foreach (var finding in findings)
        {
            var process = finding.Process;
            for (var depth = 0; process is not null && depth <= OperationBuilder.MaxDepth && started.Count < MaxStarts; depth++)
            {
                started.TryAdd(process.Key, process);
                var parent = process.Key == context.Operation.Root ? null : context.Parent(process);
                process = parent is not null && members.ContainsKey(parent.Key) ? parent : null;
            }
        }

        steps.AddRange(started.Values.Select(process => new AlertStep(
            process.Key.CreatedUtc, StatementKind.Observation, null, 0, process.Key, process.Program, LocalText.Of("step.started"), [], 0, null,
            null, process.Info?.ParentAttribution ?? AttributionQuality.Unknown)));
        steps = [.. steps.OrderBy(step => step.TimeUtc).ThenBy(step => step.Indicator ?? 0)];
        steps = [.. steps.Select(step => step.Process is { } key && members.TryGetValue(key, out var member) && member.IsRenamedTool
            ? step with { Text = LocalText.Of("step.renamed", step.Text, LocalText.Literal(member.ToolName)) }
            : step)];

        if (chain is { } present && Closing(context, present) is { } closing)
        {
            var text = present == AttackChain.DataExfiltration
                ? LocalText.Of($"chain.{present}", LocalText.Literal(closing.Target ?? ""))
                : LocalText.Of($"chain.{present}");
            steps.Add(new AlertStep(
                last, StatementKind.Hypothesis, null, 0, closing.Process.Key, closing.Process.Program, text, [], 0, closing.Target, null,
                closing.Attribution));
        }

        return steps;
    }

    private static LocalText Title(AttackChain? chain, Finding? strongest) => chain is { } present
        ? LocalText.Of($"title.{present}")
        : strongest is null ? LocalText.Of("title.Program") : Label(strongest.Indicator);

    private static LocalText Reason(Finding[] findings, Assessment assessment)
    {
        if (findings.Length == 0)
        {
            return LocalText.Of("reason.none");
        }

        var labels = LocalText.List(findings.Select(finding => Label(finding.Indicator)));
        List<LocalText> sentences = [LocalText.Of("reason.together", labels, LocalText.Literal($"{assessment.Score}"))];
        if (assessment.Chains.Count > 0)
        {
            sentences.Add(LocalText.Of("reason.related"));
        }

        if (assessment.Limits.Count > 0)
        {
            sentences.Add(LocalText.Of("reason.limited", LocalText.Sentences(assessment.Limits)));
        }

        return LocalText.Sentences(sentences);
    }

    internal static LocalText Label(IndicatorKind indicator) => LocalText.Of($"indicator.{indicator}");
}
