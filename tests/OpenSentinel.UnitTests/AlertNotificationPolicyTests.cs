using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Notifications;

namespace OpenSentinel.UnitTests;

public class AlertNotificationPolicyTests
{
    private readonly AlertNotificationPolicy _policy = new();

    private static AlertSummary Alert(int number, RiskLevel level, bool acknowledged = false) =>
        SampleData.Alert(number, level, acknowledged ? SampleData.Now : null);

    private IReadOnlyList<AlertNotification> Update(params AlertSummary[] alerts) => _policy.Update(alerts, RiskLevel.Medium);

    [Fact]
    public void Beim_ersten_Stand_wird_nur_ab_Hoch_gemeldet()
    {
        var due = Update(Alert(1, RiskLevel.Medium), Alert(2, RiskLevel.High), Alert(3, RiskLevel.Critical));

        Assert.Equal([RiskLevel.High, RiskLevel.Critical], due.Select(entry => entry.Alert.Level));
        Assert.All(due, entry => Assert.True(entry.ShowPopup));
        Assert.Empty(Update(Alert(1, RiskLevel.Medium), Alert(2, RiskLevel.High), Alert(3, RiskLevel.Critical)));
    }

    [Theory]
    [InlineData(RiskLevel.Information)]
    [InlineData(RiskLevel.Low)]
    [InlineData(RiskLevel.Medium)]
    [InlineData(RiskLevel.High)]
    [InlineData(RiskLevel.Critical)]
    public void Erster_Stand_meldet_ab_Hoch_und_nur_ab_der_Mindeststufe(RiskLevel minimum)
    {
        var due = _policy.Update([.. Enum.GetValues<RiskLevel>().Select(level => Alert((int)level + 1, level))], minimum);

        RiskLevel[] expected = minimum == RiskLevel.Critical ? [RiskLevel.Critical] : [RiskLevel.High, RiskLevel.Critical];
        Assert.Equal(expected, due.Select(entry => entry.Alert.Level));
        Assert.Equal(5, _policy.Remembered);
    }

    [Fact]
    public void Spaeter_wird_ab_Mittel_gemeldet_und_nur_ab_Hoch_als_Popup()
    {
        Update();

        var due = Update(Alert(1, RiskLevel.Low), Alert(2, RiskLevel.Medium), Alert(3, RiskLevel.High));

        Assert.Equal([(RiskLevel.Medium, false), (RiskLevel.High, true)], due.Select(entry => (entry.Alert.Level, entry.ShowPopup)));
    }

    [Fact]
    public void Eine_wieder_offene_Warnung_wird_erneut_gemeldet()
    {
        Update();
        Assert.Single(Update(Alert(1, RiskLevel.Medium)));
        Assert.Empty(Update(Alert(1, RiskLevel.Medium, acknowledged: true)));

        Assert.Single(Update(Alert(1, RiskLevel.Medium)));
        Assert.Empty(Update(Alert(1, RiskLevel.Medium)));
    }

    // In beide Richtungen: schon Gesehenes bleibt still.
    [Theory]
    [InlineData(RiskLevel.Critical, RiskLevel.Information)]
    [InlineData(RiskLevel.Information, RiskLevel.Critical)]
    public void Eine_andere_Mindeststufe_meldet_nichts_nachtraeglich(RiskLevel before, RiskLevel after)
    {
        AlertSummary[] alerts = [.. Enum.GetValues<RiskLevel>().Select(level => Alert((int)level + 1, level))];
        _policy.Update([], before);
        _policy.Update(alerts, before);

        Assert.Empty(_policy.Update(alerts, after));
        Assert.Empty(_policy.Update(alerts, before));
    }

    [Fact]
    public void Anstieg_ueber_die_Schwelle_wird_gemeldet()
    {
        _policy.Update([], RiskLevel.High);
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.Low)], RiskLevel.High));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.Medium)], RiskLevel.High));

        var due = Assert.Single(_policy.Update([Alert(1, RiskLevel.High)], RiskLevel.High));

        Assert.True(due.ShowPopup);
    }

    [Fact]
    public void Erneut_nur_bei_gestiegener_Stufe()
    {
        Update();
        Assert.Single(Update(Alert(1, RiskLevel.High)));
        Assert.Empty(Update(Alert(1, RiskLevel.High)));
        Assert.Empty(Update(Alert(1, RiskLevel.Medium)));
        Assert.Empty(Update(Alert(1, RiskLevel.High, acknowledged: true)));
        Assert.Single(Update(Alert(1, RiskLevel.Critical)));
    }

    [Fact]
    public void Zurueckgenommene_und_wieder_gestiegene_werden_erneut_gemeldet()
    {
        Assert.Single(Update(Alert(1, RiskLevel.High)));
        Assert.Empty(Update(Alert(1, RiskLevel.Information)));

        Assert.True(Assert.Single(Update(Alert(1, RiskLevel.High))).ShowPopup);
    }

    [Fact]
    public void Bestaetigte_werden_nicht_gemeldet_bis_sie_steigen()
    {
        Assert.Empty(Update(Alert(1, RiskLevel.High, acknowledged: true)));
        Assert.Single(Update(Alert(1, RiskLevel.Critical)));
    }

    [Fact]
    public void Vergisst_nicht_mehr_genannte_Warnungen()
    {
        Update(Alert(1, RiskLevel.High), Alert(2, RiskLevel.High));
        Assert.Equal(2, _policy.Remembered);

        Update(Alert(2, RiskLevel.High));

        Assert.Equal(1, _policy.Remembered);
    }
}
