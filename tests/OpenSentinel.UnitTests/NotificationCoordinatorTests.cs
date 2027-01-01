using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;
using OpenSentinel.Notifications;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class NotificationCoordinatorTests
{
    private readonly PopupViewModel _popup = new(new FakeClient(), new FixedTime());
    private readonly List<TrayHint> _hints = [];
    private bool _medium = true;
    private readonly NotificationCoordinator _coordinator;

    public NotificationCoordinatorTests()
    {
        _coordinator = new NotificationCoordinator(_popup, () => _medium);
        _coordinator.HintRequested += _hints.Add;
    }

    [Fact]
    public async Task Mittel_nur_als_Hinweis_Hoch_auch_als_Popup()
    {
        await _coordinator.UpdateAsync([]);
        await _coordinator.UpdateAsync([SampleData.Alert(1, RiskLevel.Medium)]);
        Assert.False(_popup.HasItems);
        Assert.False(Assert.Single(_hints).IsSevere);

        await _coordinator.UpdateAsync([SampleData.Alert(2, RiskLevel.High)]);

        Assert.True(_popup.HasItems);
        Assert.Equal(SampleData.Alert(2, RiskLevel.High).Id, _hints[1].AlertId);
    }

    [Fact]
    public async Task Abgeschaltet_bleibt_Mittel_still_Hoch_nicht()
    {
        _medium = false;
        await _coordinator.UpdateAsync([]);

        await _coordinator.UpdateAsync([SampleData.Alert(1, RiskLevel.Medium)]);
        Assert.Empty(_hints);

        await _coordinator.UpdateAsync([SampleData.Alert(1, RiskLevel.Medium), SampleData.Alert(2, RiskLevel.Critical)]);
        Assert.Single(_hints);
        Assert.Equal(1, _popup.Count);
    }

    [Fact]
    public void Mehrere_werden_zusammengefasst_und_gekuerzt()
    {
        var long1 = SampleData.Alert(1, RiskLevel.High, title: new string('t', 100), program: "C:\\a‮.exe") with
        {
            Reason = LocalText.Literal(string.Concat(Enumerable.Repeat("😀", 300))),
        };
        var german = new Localizer();

        var single = NotificationCoordinator.Compose([new AlertNotification(long1, true)], german)!;
        var several = NotificationCoordinator.Compose(
            [new AlertNotification(long1, true), new AlertNotification(SampleData.Alert(2, RiskLevel.Critical), true)], german)!;

        Assert.True(single.Title.Length <= 63 && single.Text.Length <= 255);
        Assert.StartsWith("Hoch: ", single.Title, StringComparison.Ordinal);
        Assert.StartsWith("a�.exe: ", single.Text, StringComparison.Ordinal);
        Assert.False(char.IsHighSurrogate(single.Text[^2]));
        Assert.Equal(("2 neue Warnungen, höchste Stufe Kritisch", (Guid?)null), (several.Title, several.AlertId));
        Assert.Null(NotificationCoordinator.Compose([], german));
    }
}
