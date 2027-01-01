using Microsoft.Win32;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public sealed class UiSettingsTests : IDisposable
{
    private readonly TempDirectory _directory = new();
    private readonly FakeAutostart _autostart = new();
    private readonly FakeWindowsNotifications _notifications = new();

    public void Dispose() => _directory.Dispose();

    private UiSettingsStore Store => new(_directory.File(@"neu\ui.json"));

    [Fact]
    public void Speichert_und_liest()
    {
        Assert.Equal(3, Store.Load().NotifyLevel);

        Store.Save(new UiSettings(NotifyLevel: 5));

        Assert.Equal(5, Store.Load().NotifyLevel);
    }

    [Theory]
    [InlineData("""{"NotifyMedium":false}""", 2)]
    [InlineData("""{"NotifyMedium":true}""", 3)]
    [InlineData("""{"NotifyMedium":"nein"}""", 3)]
    [InlineData("""{}""", 3)]
    [InlineData("""{"NotifyLevel":1}""", 1)]
    [InlineData("""{"NotifyLevel":5,"NotifyMedium":false}""", 5)]
    [InlineData("""{"NotifyLevel":0}""", 3)]
    [InlineData("""{"NotifyLevel":6,"NotifyMedium":false}""", 3)]
    [InlineData("""{"NotifyLevel":-1}""", 3)]
    [InlineData("""{"NotifyLevel":2.5}""", 3)]
    [InlineData("""{"NotifyLevel":99999999999}""", 3)]
    [InlineData("""{"NotifyLevel":"4"}""", 3)]
    [InlineData("""{"NotifyLevel":null}""", 3)]
    public void Alte_und_ungueltige_Stufen_behalten_die_Sprache(string content, int expected)
    {
        File.WriteAllText(_directory.File("ui.json"), content[..^1] + (content == "{}" ? "" : ",") + "\"Language\":\"en\"}");

        Assert.Equal(new UiSettings(expected, "en"), new UiSettingsStore(_directory.File("ui.json")).Load());
    }

    [Theory]
    [InlineData("\"modern\"", "modern")]
    [InlineData("\"classic\"", "classic")]
    [InlineData("\"neu\"", null)]
    [InlineData("\"\"", null)]
    [InlineData("null", null)]
    [InlineData("2", null)]
    [InlineData("true", null)]
    [InlineData("{}", null)]
    [InlineData("[\"modern\"]", null)]
    public void Unbrauchbares_Design_ersetzt_nur_sich_selbst(string design, string? expected)
    {
        var file = _directory.File("ui.json");
        File.WriteAllText(file, $$"""{"NotifyLevel":4,"Language":"en","Design":{{design}}}""");

        Assert.Equal(new UiSettings(4, "en", expected), new UiSettingsStore(file).Load());
    }

    [Fact]
    public void Design_wird_gespeichert_und_gelesen()
    {
        Assert.Null(Store.Load().Design);

        Store.Save(new UiSettings(4, "en", "modern"));

        Assert.Equal(new UiSettings(4, "en", "modern"), Store.Load());
    }

    [Fact]
    public void Der_alte_Schalter_wird_nicht_mehr_geschrieben()
    {
        var file = _directory.File("ui.json");
        File.WriteAllText(file, """{"NotifyMedium":false,"Language":"en"}""");
        var store = new UiSettingsStore(file);

        store.Save(store.Load());

        Assert.DoesNotContain("NotifyMedium", File.ReadAllText(file), StringComparison.Ordinal);
        Assert.Equal(new UiSettings(2, "en"), store.Load());
    }

    [Theory]
    [InlineData("")]
    [InlineData("{kaputt")]
    [InlineData("null")]
    [InlineData("[1,2]")]
    public void Defekte_Datei_ergibt_Standardwerte(string content)
    {
        File.WriteAllText(_directory.File("ui.json"), content);

        Assert.Equal(new UiSettings(), new UiSettingsStore(_directory.File("ui.json")).Load());
    }

    [Fact]
    public void Einstellungsseite_speichert_und_schaltet_den_Autostart()
    {
        var view = new SettingsViewModel(Store, _autostart, _notifications);
        Assert.Equal((false, 3), (view.StartWithWindows, view.NotifyLevel));

        view.StartWithWindows = true;
        view.NotifyLevel = 2;

        Assert.True(_autostart.IsEnabled);
        Assert.Equal(2, Store.Load().NotifyLevel);
        Assert.Equal(2, new SettingsViewModel(Store, _autostart, _notifications).NotifyLevel);
    }

    // Beim Ziehen meldet der Regler oft denselben Wert; geschrieben wird nur eine andere Stufe.
    [Fact]
    public void Gespeichert_wird_nur_eine_geaenderte_Stufe()
    {
        var file = _directory.File("ui.json");
        var view = new SettingsViewModel(new UiSettingsStore(file), _autostart, _notifications);
        view.NotifyLevel = 3;
        Assert.False(File.Exists(file));

        view.NotifyLevel = 4;
        File.Delete(file);
        view.NotifyLevel = 4;

        Assert.False(File.Exists(file));
    }

    [Fact]
    public void Schreibfehler_werden_gemeldet()
    {
        _autostart.Failure = new UnauthorizedAccessException();
        File.WriteAllText(_directory.File("datei"), "");
        var view = new SettingsViewModel(
            new UiSettingsStore(_directory.File(@"datei\ui.json")), _autostart, _notifications);

        view.StartWithWindows = true;
        Assert.Contains("Autostart", view.Message, StringComparison.Ordinal);

        view.NotifyLevel = 2;
        Assert.Contains("gespeichert", view.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Einstellungsseite_zeigt_ausgeschaltete_Benachrichtigungen()
    {
        _notifications.Disabled = true;

        Assert.True(new SettingsViewModel(Store, _autostart, _notifications).NotificationsDisabled);
    }

    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(UnauthorizedAccessException))]
    [InlineData(typeof(System.Security.SecurityException))]
    public void Lesefehler_ergibt_keinen_Hinweis(Type failure)
    {
        _notifications.Disabled = true;
        var view = new SettingsViewModel(Store, _autostart, _notifications);

        _notifications.Failure = (Exception)Activator.CreateInstance(failure)!;
        view.ReadWindowsNotifications();

        Assert.False(view.NotificationsDisabled);
    }

    // Ein eigener Schlüssel nur für den Test, nie der echte von Windows.
    [Fact]
    public void Benachrichtigungen_sind_nur_bei_Null_aus()
    {
        var subKey = $@"Software\OpenSentinel-Test-{Guid.NewGuid():N}";
        var notifications = new RegistryWindowsNotifications(subKey);
        try
        {
            Assert.False(notifications.AreDisabled);
            using (var key = Registry.CurrentUser.CreateSubKey(subKey))
            {
                Assert.False(notifications.AreDisabled);
                foreach (var (value, disabled) in new (object, bool)[] { (0, true), (1, false), (2, false), ("0", false) })
                {
                    key.SetValue(RegistryWindowsNotifications.ValueName, value);
                    Assert.Equal(disabled, notifications.AreDisabled);
                }
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
        }
    }

    // Ein eigener Schlüssel nur für den Test, nie „Run“.
    [Fact]
    public void Autostart_schreibt_den_Pfad_in_Anfuehrungszeichen()
    {
        var subKey = $@"Software\OpenSentinel-Test-{Guid.NewGuid():N}";
        try
        {
            var autostart = new RegistryAutostart(@"C:\Program Files\OpenSentinel\ui.exe", subKey);
            Assert.False(autostart.IsEnabled);
            autostart.SetEnabled(false);

            autostart.SetEnabled(true);

            Assert.True(autostart.IsEnabled);
            using (var key = Registry.CurrentUser.OpenSubKey(subKey)!)
            {
                Assert.Equal("\"C:\\Program Files\\OpenSentinel\\ui.exe\" --tray", key.GetValue(RegistryAutostart.ValueName));
            }

            Assert.False(new RegistryAutostart(@"D:\anderswo\ui.exe", subKey).IsEnabled);
            autostart.SetEnabled(false);
            Assert.False(autostart.IsEnabled);
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
        }
    }
}
