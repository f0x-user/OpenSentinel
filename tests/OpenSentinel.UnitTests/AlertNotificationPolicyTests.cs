using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Notifications;

namespace OpenSentinel.UnitTests;

public class AlertNotificationPolicyTests
{
    private readonly AlertNotificationPolicy _policy = new();

    private static AlertSummary Alert(int number, RiskLevel level, bool acknowledged = false) =>
        SampleData.Alert(number, level, acknowledged ? SampleData.Now : null);

    [Fact]
    public void Beim_ersten_Stand_wird_nur_ab_Hoch_gemeldet()
    {
        var due = _policy.Update([Alert(1, RiskLevel.Medium), Alert(2, RiskLevel.High), Alert(3, RiskLevel.Critical)]);

        Assert.Equal([RiskLevel.High, RiskLevel.Critical], due.Select(entry => entry.Alert.Level));
        Assert.All(due, entry => Assert.True(entry.ShowPopup));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.Medium), Alert(2, RiskLevel.High), Alert(3, RiskLevel.Critical)]));
    }

    [Fact]
    public void Spaeter_wird_ab_Mittel_gemeldet_und_nur_ab_Hoch_als_Popup()
    {
        _policy.Update([]);

        var due = _policy.Update([Alert(1, RiskLevel.Low), Alert(2, RiskLevel.Medium), Alert(3, RiskLevel.High)]);

        Assert.Equal([(RiskLevel.Medium, false), (RiskLevel.High, true)], due.Select(entry => (entry.Alert.Level, entry.ShowPopup)));
    }

    [Fact]
    public void Erneut_nur_bei_gestiegener_Stufe()
    {
        _policy.Update([]);
        Assert.Single(_policy.Update([Alert(1, RiskLevel.High)]));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.High)]));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.Medium)]));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.High, acknowledged: true)]));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.High)]));
        Assert.Single(_policy.Update([Alert(1, RiskLevel.Critical)]));
    }

    [Fact]
    public void Zurueckgenommene_und_wieder_gestiegene_werden_erneut_gemeldet()
    {
        Assert.Single(_policy.Update([Alert(1, RiskLevel.High)]));
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.Information)]));

        Assert.True(Assert.Single(_policy.Update([Alert(1, RiskLevel.High)])).ShowPopup);
    }

    [Fact]
    public void Bestaetigte_werden_nicht_gemeldet_bis_sie_steigen()
    {
        Assert.Empty(_policy.Update([Alert(1, RiskLevel.High, acknowledged: true)]));
        Assert.Single(_policy.Update([Alert(1, RiskLevel.Critical)]));
    }

    [Fact]
    public void Vergisst_nicht_mehr_genannte_Warnungen()
    {
        _policy.Update([Alert(1, RiskLevel.High), Alert(2, RiskLevel.High)]);
        Assert.Equal(2, _policy.Remembered);

        _policy.Update([Alert(2, RiskLevel.High)]);

        Assert.Equal(1, _policy.Remembered);
    }
}
