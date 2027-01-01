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
        Assert.True(Store.Load().NotifyMedium);

        Store.Save(new UiSettings(NotifyMedium: false));

        Assert.False(Store.Load().NotifyMedium);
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
        Assert.Equal((false, true), (view.StartWithWindows, view.NotifyMedium));

        view.StartWithWindows = true;
        view.NotifyMedium = false;

        Assert.True(_autostart.IsEnabled);
        Assert.False(Store.Load().NotifyMedium);
        Assert.False(new SettingsViewModel(Store, _autostart, _notifications).NotifyMedium);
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

        view.NotifyMedium = false;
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
