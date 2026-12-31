using OpenSentinel.Analysis;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using K = OpenSentinel.Core.Alerts.IndicatorKind;

namespace OpenSentinel.UnitTests;

public class RiskAssessmentTests
{
    // Die Ausnahme für Telemetrie gilt nur, wenn sonst nichts auffällt und die Überwachung vollständig war.
    [Theory]
    [InlineData(null, false, AttributionQuality.Exact, RiskLevel.Low)]
    [InlineData(K.NewDestination, false, AttributionQuality.Exact, RiskLevel.Low)]
    [InlineData(K.UnusualModule, false, AttributionQuality.Exact, RiskLevel.Medium)]
    [InlineData(K.SystemNameElsewhere, false, AttributionQuality.Exact, RiskLevel.Medium)]
    [InlineData(null, true, AttributionQuality.Exact, RiskLevel.Medium)]
    [InlineData(null, false, AttributionQuality.Inferred, RiskLevel.Medium)]
    public void Likely_telemetry_is_lowered_only_without_other_signs(K? other, bool gap, AttributionQuality attribution, RiskLevel expected)
    {
        var time = new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc);
        List<IndicatorFact> facts =
        [
            new(K.ManyPersonalFiles, time, time),
            new(K.ArchiveAfterRead, time, time),
            new(K.UploadAfterRead, time, time, attribution, LikelyTelemetry: true),
        ];
        if (other is { } indicator)
        {
            facts.Add(new IndicatorFact(indicator, time, time));
        }

        Assert.Equal(expected, RiskAssessment.Assess(facts, new OperationTraits(false, false, false, gap)).Level);
    }

    private static readonly OperationTraits Plain = new(false, false, true, false);
    private static readonly K[] Exfiltration =
        [K.UnfamiliarProgram, K.ManyPersonalFiles, K.ArchiveAfterRead, K.ArchiveHandover, K.UploadAfterRead, K.NoDomain];

    private static IndicatorFact Fact(K kind, int at = 0) => new(kind, Scenario.At(at), Scenario.At(at));

    private static Assessment Assess(OperationTraits traits, params K[] kinds) =>
        RiskAssessment.Assess([.. kinds.Select(kind => Fact(kind))], traits);

    private static Assessment Change(K kind, Func<IndicatorFact, IndicatorFact> change) =>
        RiskAssessment.Assess([.. Exfiltration.Select(k => k == kind ? change(Fact(k)) : Fact(k))], Plain);

    [Theory]
    [InlineData(RiskLevel.Information, K.UnfamiliarProgram, K.NoDomain)] // 25
    [InlineData(RiskLevel.Information, K.UnfamiliarProgram, K.NewProgram)]
    [InlineData(RiskLevel.Low, K.CredentialAccess)] // 30, ein Merkmal
    [InlineData(RiskLevel.Low, K.SecurityChange)]
    [InlineData(RiskLevel.Low, K.UnfamiliarProgram, K.AutostartChange)] // 35
    [InlineData(RiskLevel.Medium, K.CredentialAccess, K.UnfamiliarProgram)] // 45
    [InlineData(RiskLevel.Medium, K.CredentialAccess, K.SecurityChange, K.LargeUpload)] // 75 ohne Kette
    public void Stufen_folgen_Punkten_und_Merkmalen(RiskLevel expected, params K[] kinds) =>
        Assert.Equal(expected, Assess(Plain, kinds).Level);

    [Fact]
    public void Volle_Kette_ist_kritisch()
    {
        var result = Assess(Plain, Exfiltration);

        Assert.Equal(RiskLevel.Critical, result.Level);
        Assert.Equal(100, result.Score);
        Assert.Equal([AttackChain.DataExfiltration], result.Chains);
        Assert.Empty(result.Limits);
    }

    [Fact]
    public void Unter_95_Punkten_hoechstens_hoch() =>
        Assert.Equal(RiskLevel.High, Assess(Plain, K.ManyPersonalFiles, K.ArchiveAfterRead, K.ArchiveHandover, K.UploadAfterRead).Level);

    [Theory]
    [InlineData(K.HiddenCommand, K.AutostartChange, AttackChain.Persistence)]
    [InlineData(K.SecurityChange, K.AutostartChange, AttackChain.ProtectionDisabled)]
    [InlineData(K.InterpreterFromDocumentApp, K.ExternalContactAfterInterpreter, AttackChain.DocumentExecution)]
    public void Ketten_verlangen_die_richtige_Reihenfolge(K cause, K effect, AttackChain chain)
    {
        Assert.Equal([chain], RiskAssessment.Assess([Fact(cause, 10), Fact(effect, 11)], Plain).Chains);
        Assert.Empty(RiskAssessment.Assess([Fact(cause, 10), Fact(effect, 9)], Plain).Chains);
    }

    [Fact]
    public void Nur_geschuetzte_Programme_warnen_nie() =>
        Assert.Equal(RiskLevel.Information, Assess(new(true, true, false, false), Exfiltration).Level);

    [Fact]
    public void Nur_vertraute_Programme_brauchen_ein_besonderes_Merkmal()
    {
        var trusted = new OperationTraits(false, true, false, false);

        Assert.Equal(RiskLevel.Information, Assess(trusted, K.ManyPersonalFiles, K.UploadAfterRead).Level);
        Assert.Equal(RiskLevel.Medium, Assess(trusted, K.CredentialAccess, K.UploadAfterRead).Level);
        Assert.Equal(RiskLevel.Medium, Assess(trusted, K.ChangedProgram, K.ManyPersonalFiles, K.UploadAfterRead).Level);
    }

    [Fact]
    public void Ohne_unbekanntes_Programm_hoechstens_mittel()
    {
        var known = Plain with { HasUnfamiliar = false };

        Assert.Equal(RiskLevel.Medium, Assess(known, K.ManyPersonalFiles, K.ArchiveAfterRead, K.ArchiveHandover, K.UploadAfterRead).Level);
        Assert.Equal(RiskLevel.High, Assess(known, K.CredentialAccess, K.ArchiveAfterRead, K.UploadAfterRead).Level);
    }

    [Fact]
    public void Unsichere_Zuordnung_begrenzt()
    {
        Assert.Equal(RiskLevel.Medium, Change(K.UploadAfterRead, f => f with { Attribution = AttributionQuality.Unknown }).Level);
        Assert.Equal(RiskLevel.High, Change(K.UploadAfterRead, f => f with { Attribution = AttributionQuality.Inferred }).Level);
        // „Ohne Domain“ gehört nicht zur Kette.
        Assert.Equal(RiskLevel.Critical, Change(K.NoDomain, f => f with { Attribution = AttributionQuality.Unknown }).Level);
    }

    [Fact]
    public void Offene_Pruefung_begrenzt_auf_mittel() =>
        Assert.Equal(RiskLevel.Medium, Change(K.ManyPersonalFiles, f => f with { CheckPending = true }).Level);

    [Fact]
    public void Luecke_begrenzt_auf_hoch()
    {
        var result = Assess(Plain with { HasLossGap = true }, Exfiltration);

        Assert.Equal(RiskLevel.High, result.Level);
        Assert.Single(result.Limits);
    }
}
