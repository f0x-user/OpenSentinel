using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>Zeitlich geordnete Abfolge von Merkmalen.</summary>
public enum AttackChain
{
    DataExfiltration,
    ProtectionDisabled,
    Persistence,
    DocumentExecution,
}

/// <param name="CheckPending">Die Prüfung des beteiligten Programms steht noch aus.</param>
/// <param name="LikelyTelemetry">Wenig gesendet, von einem Programm mit bekannter Telemetrie, das nichts von den Daten gelesen hat.</param>
public sealed record IndicatorFact(
    IndicatorKind Indicator,
    DateTime FirstUtc,
    DateTime LastUtc,
    AttributionQuality Attribution = AttributionQuality.Exact,
    bool CheckPending = false,
    bool LikelyTelemetry = false);

/// <param name="HasLossGap">Im Zeitraum fehlen Ereignisse.</param>
public sealed record OperationTraits(bool OnlyProtected, bool OnlyTrusted, bool HasUnfamiliar, bool HasLossGap);

/// <param name="Essential">Merkmale, auf denen die Ketten beruhen.</param>
/// <param name="Limits">Obergrenzen, die die Stufe tatsächlich gesenkt haben.</param>
public sealed record Assessment(
    RiskLevel Level,
    int Score,
    IReadOnlyList<AttackChain> Chains,
    IReadOnlyList<IndicatorKind> Essential,
    IReadOnlyList<string> Limits);

/// <summary>Bestimmt aus den Merkmalen eines Vorgangs die Stufe.</summary>
public static class RiskAssessment
{
    public static int Points(IndicatorKind indicator) => indicator switch
    {
        IndicatorKind.UnfamiliarProgram => 15,
        IndicatorKind.NewProgram or IndicatorKind.ChangedProgram => 10,
        IndicatorKind.ManyPersonalFiles => 20,
        IndicatorKind.CredentialAccess => 30,
        IndicatorKind.ArchiveAfterRead => 15,
        IndicatorKind.ArchiveHandover => 10,
        IndicatorKind.UploadAfterRead => 30,
        IndicatorKind.LargeUpload or IndicatorKind.NewDestination or IndicatorKind.NoDomain => 10,
        IndicatorKind.ManyDestinations => 15,
        IndicatorKind.ExternalContactAfterInterpreter => 25,
        IndicatorKind.InterpreterFromDocumentApp => 35,
        IndicatorKind.InterpreterFromUnfamiliar or IndicatorKind.HiddenCommand => 10,
        IndicatorKind.SystemNameElsewhere => 30,
        IndicatorKind.UnusualModule => 15,
        IndicatorKind.AutostartChange => 20,
        IndicatorKind.SecurityChange => 35,
        _ => throw new ArgumentOutOfRangeException(nameof(indicator)),
    };

    /// <summary>Ob das Merkmal ein Verhalten beschreibt und nicht nur das Programm.</summary>
    public static bool IsBehavior(IndicatorKind indicator) => indicator >= IndicatorKind.ManyPersonalFiles;

    public static Assessment Assess(IReadOnlyCollection<IndicatorFact> facts, OperationTraits traits)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(traits);
        var byKind = facts.ToDictionary(fact => fact.Indicator);
        var score = facts.Sum(fact => Points(fact.Indicator));
        var behavior = facts.Count(fact => IsBehavior(fact.Indicator));
        var (chains, essential) = Chains(byKind);

        var level = RiskLevel.Information;
        if (score >= 95 && chains.Count > 0 && behavior >= 4)
        {
            level = RiskLevel.Critical;
        }
        else if (score >= 70 && chains.Count > 0 && behavior >= 2)
        {
            level = RiskLevel.High;
        }
        else if (score >= 45 && facts.Count >= 2 && behavior >= 1)
        {
            level = RiskLevel.Medium;
        }
        else if (score >= 30 && behavior >= 1)
        {
            level = RiskLevel.Low;
        }

        var limits = new List<string>();
        void Limit(bool applies, RiskLevel maximum, string reason)
        {
            if (applies && level > maximum)
            {
                level = maximum;
                limits.Add(reason);
            }
        }

        bool Has(IndicatorKind indicator) => byKind.ContainsKey(indicator);

        Limit(traits.OnlyProtected, RiskLevel.Information, "Nur Programme aus geschützten Ordnern sind beteiligt.");
        if (traits.OnlyTrusted)
        {
            var notable = Has(IndicatorKind.CredentialAccess) || Has(IndicatorKind.InterpreterFromDocumentApp)
                || Has(IndicatorKind.SystemNameElsewhere) || Has(IndicatorKind.NewProgram) || Has(IndicatorKind.ChangedProgram);
            Limit(!notable, RiskLevel.Information, "Nur signierte oder geschützte Programme sind beteiligt.");
            Limit(true, RiskLevel.Medium, "Nur signierte oder geschützte Programme sind beteiligt.");
        }

        // Übergaben zwischen Prozessen sind unsichtbar: Die Warnung bleibt bestehen, nur ihre Stufe sinkt. Dass das
        // Programm nichts gelesen hat, zählt nur bei lückenloser Überwachung.
        Limit(
            !traits.HasUnfamiliar && !traits.HasLossGap
                && byKind.TryGetValue(IndicatorKind.UploadAfterRead, out var upload)
                && upload is { LikelyTelemetry: true, Attribution: AttributionQuality.Exact }
                && facts.All(fact => fact.Indicator is IndicatorKind.ManyPersonalFiles or IndicatorKind.ArchiveAfterRead
                    or IndicatorKind.UploadAfterRead or IndicatorKind.NewDestination),
            RiskLevel.Low,
            "Wenig gesendet, von einem Programm mit bekannter Telemetrie, das selbst keine der Dateien gelesen hat.");
        Limit(
            !traits.HasUnfamiliar && !Has(IndicatorKind.CredentialAccess) && !Has(IndicatorKind.InterpreterFromDocumentApp)
                && !Has(IndicatorKind.HiddenCommand),
            RiskLevel.Medium,
            "Kein unbekanntes Programm, kein Zugriff auf Zugangsdaten und kein auffälliger Start.");
        Limit(
            essential.Any(indicator => byKind[indicator].Attribution == AttributionQuality.Unknown),
            RiskLevel.Medium,
            "Ein wesentlicher Schritt ist keinem Prozess sicher zugeordnet.");
        Limit(essential.Any(indicator => byKind[indicator].CheckPending), RiskLevel.Medium, "Eine Programmprüfung steht noch aus.");
        Limit(
            traits.HasLossGap || essential.Any(indicator => byKind[indicator].Attribution != AttributionQuality.Exact),
            RiskLevel.High,
            "Für „kritisch“ fehlen eine exakte Zuordnung oder eine lückenlose Überwachung.");

        return new Assessment(level, score, chains, essential, limits);
    }

    private static (List<AttackChain> Chains, IndicatorKind[] Essential) Chains(Dictionary<IndicatorKind, IndicatorFact> facts)
    {
        var chains = new List<AttackChain>();
        var essential = new SortedSet<IndicatorKind>();

        IEnumerable<IndicatorFact> Present(params IndicatorKind[] kinds) =>
            kinds.Where(facts.ContainsKey).Select(kind => facts[kind]);

        // Verbindet jede Ursache mit jeder Folge, die nicht vor ihr lag.
        void Chain(AttackChain chain, IEnumerable<IndicatorFact> causes, IEnumerable<IndicatorFact> effects)
        {
            foreach (var cause in causes)
            {
                foreach (var effect in effects.Where(effect => cause.FirstUtc <= effect.LastUtc))
                {
                    if (!chains.Contains(chain))
                    {
                        chains.Add(chain);
                    }

                    essential.Add(cause.Indicator);
                    essential.Add(effect.Indicator);
                }
            }
        }

        // Dass vorher gelesen wurde, ist schon Bedingung des Merkmals.
        if (facts.ContainsKey(IndicatorKind.UploadAfterRead))
        {
            chains.Add(AttackChain.DataExfiltration);
            foreach (var fact in Present(
                IndicatorKind.ManyPersonalFiles, IndicatorKind.CredentialAccess, IndicatorKind.ArchiveAfterRead, IndicatorKind.UploadAfterRead))
            {
                essential.Add(fact.Indicator);
            }
        }

        Chain(AttackChain.ProtectionDisabled, Present(IndicatorKind.SecurityChange),
            Present(IndicatorKind.UploadAfterRead, IndicatorKind.AutostartChange));
        Chain(AttackChain.Persistence,
            Present(IndicatorKind.InterpreterFromDocumentApp, IndicatorKind.InterpreterFromUnfamiliar, IndicatorKind.HiddenCommand,
                IndicatorKind.SystemNameElsewhere, IndicatorKind.UnusualModule),
            Present(IndicatorKind.AutostartChange, IndicatorKind.SecurityChange));
        Chain(AttackChain.DocumentExecution, Present(IndicatorKind.InterpreterFromDocumentApp),
            Present(IndicatorKind.ExternalContactAfterInterpreter));
        return (chains, [.. essential]);
    }
}
