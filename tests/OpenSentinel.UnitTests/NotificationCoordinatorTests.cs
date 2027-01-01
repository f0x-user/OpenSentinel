using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.Notifications;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class NotificationCoordinatorTests
{
    private readonly PopupViewModel _popup = new(new FakeClient(), new FixedTime());
    private readonly List<TrayHint> _hints = [];
    private RiskLevel _minimum = RiskLevel.Medium;
    private readonly NotificationCoordinator _coordinator;

    public NotificationCoordinatorTests()
    {
        _coordinator = new NotificationCoordinator(_popup, () => _minimum);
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

    public static TheoryData<int, RiskLevel, bool, bool> Levels()
    {
        // Stufe des Reglers und niedrigste gemeldete Warnung.
        RiskLevel[] lowest = [RiskLevel.Critical, RiskLevel.High, RiskLevel.Medium, RiskLevel.Low, RiskLevel.Information];
        var data = new TheoryData<int, RiskLevel, bool, bool>();
        for (var setting = 1; setting <= lowest.Length; setting++)
        {
            foreach (var level in Enum.GetValues<RiskLevel>())
            {
                var hint = level >= lowest[setting - 1];
                data.Add(setting, level, hint, hint && level >= RiskLevel.High);
            }
        }

        return data;
    }

    // Über die Einstellungen selbst, damit auch die Zuordnung der Reglerstellung geprüft ist.
    [Theory]
    [MemberData(nameof(Levels))]
    public async Task Jede_Meldestufe_gegen_jede_Warnstufe(int setting, RiskLevel level, bool hint, bool popup)
    {
        using var directory = new TempDirectory();
        var settings = new SettingsViewModel(
            new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications())
        {
            NotifyLevel = setting,
        };
        var coordinator = new NotificationCoordinator(_popup, () => settings.MinimumLevel);
        coordinator.HintRequested += _hints.Add;
        await coordinator.UpdateAsync([]);

        await coordinator.UpdateAsync([SampleData.Alert(1, level)]);

        Assert.Equal((hint, popup), (_hints.Count == 1, _popup.HasItems));
    }

    [Fact]
    public async Task Geaenderte_Stufe_gilt_ab_dem_naechsten_Stand_ohne_Nachmeldung()
    {
        _minimum = RiskLevel.Critical;
        await _coordinator.UpdateAsync([]);
        await _coordinator.UpdateAsync([SampleData.Alert(1, RiskLevel.Medium), SampleData.Alert(2, RiskLevel.High)]);

        _minimum = RiskLevel.Information;
        await _coordinator.UpdateAsync([SampleData.Alert(1, RiskLevel.Medium), SampleData.Alert(2, RiskLevel.High)]);
        Assert.Empty(_hints);
        Assert.False(_popup.HasItems);

        await _coordinator.UpdateAsync(
            [SampleData.Alert(1, RiskLevel.Medium), SampleData.Alert(2, RiskLevel.High), SampleData.Alert(3, RiskLevel.Low)]);
        Assert.Equal(SampleData.Alert(3, RiskLevel.Low).Id, Assert.Single(_hints).AlertId);
    }

    [Fact]
    public async Task Strengere_Stufe_raeumt_das_Popup_und_lockerere_holt_nichts_zurueck()
    {
        IReadOnlyList<AlertSummary> alerts = [SampleData.Alert(1, RiskLevel.High), SampleData.Alert(2, RiskLevel.Critical)];
        await _coordinator.UpdateAsync(alerts);
        Assert.Equal(2, _popup.Count);

        _minimum = RiskLevel.High;
        _coordinator.ApplyMinimumLevel();
        Assert.Equal(2, _popup.Count);

        _minimum = RiskLevel.Critical;
        _coordinator.ApplyMinimumLevel();
        Assert.Equal(1, _popup.Count);

        _minimum = RiskLevel.Information;
        _coordinator.ApplyMinimumLevel();
        await _coordinator.UpdateAsync(alerts);
        Assert.Equal(1, _popup.Count);
        Assert.Single(_hints);
    }

    [Fact]
    public async Task Waehrend_des_Ladens_strenger_gestellt_kommt_nichts_Neues_ins_Popup()
    {
        var client = new FakeClient();
        var popup = new PopupViewModel(client, new FixedTime());
        var coordinator = new NotificationCoordinator(popup, () => _minimum);
        await popup.AddAsync([SampleData.Alert(1, RiskLevel.Critical)]);
        var answer = new TaskCompletionSource<PipeResponse>();
        client.Answer = (_, _) => answer.Task;

        // Die geänderte erste Warnung lädt ihr Ziel neu; währenddessen wird die Stufe geändert.
        var update = coordinator.UpdateAsync(
            [SampleData.Alert(1, RiskLevel.Critical, title: "neu"), SampleData.Alert(2, RiskLevel.High)]);
        _minimum = RiskLevel.Critical;
        coordinator.ApplyMinimumLevel();
        answer.SetResult(SampleData.Details(SampleData.Alert(1, RiskLevel.Critical).Id));
        await update;

        Assert.Equal(1, popup.Count);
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
