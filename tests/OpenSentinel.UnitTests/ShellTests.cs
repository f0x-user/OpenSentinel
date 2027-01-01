using System.Diagnostics;
using System.Runtime.InteropServices;
using OpenSentinel.UI.Shell;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public class ShellTests
{
    [Fact]
    public async Task Zweiter_Start_ruft_die_erste_Instanz()
    {
        var name = $@"Local\OpenSentinel.Test.{Guid.NewGuid():N}";
        using var first = new SingleInstance(name);
        var shown = new TaskCompletionSource();
        first.OnShowRequested(() =>
        {
            first.ConfirmShown();
            shown.SetResult();
        });

        using (var second = new SingleInstance(name))
        {
            Assert.True(first.IsFirst);
            Assert.False(second.IsFirst);
            Assert.True(second.ShowFirst(TimeSpan.FromSeconds(10)));
        }

        await shown.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    [Fact]
    public void Ein_belegter_Name_ohne_Antwort_gilt_nicht_als_laufende_Oberflaeche()
    {
        var name = @"Local\OpenSentinel-Test-" + Guid.NewGuid();
        using var stranger = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Show");
        using var instance = new SingleInstance(name);

        Assert.False(instance.IsFirst);
        Assert.False(instance.ShowFirst(TimeSpan.FromMilliseconds(50)));
    }

    [Theory]
    [InlineData(".Show")]
    [InlineData(".Shown")]
    public void Ein_mit_anderer_Art_belegter_Name_verhindert_den_Start_nicht(string suffix)
    {
        var name = @"Local\OpenSentinel-Test-" + Guid.NewGuid();
        using var stranger = new Mutex(false, name + suffix);
        using var instance = new SingleInstance(name);
        instance.OnShowRequested(() => { });
        instance.ConfirmShown();

        Assert.False(instance.IsFirst);
        Assert.False(instance.ShowFirst(TimeSpan.FromSeconds(10)));
    }

    [Theory]
    [InlineData(TrayState.Ok)]
    [InlineData(TrayState.Alert)]
    [InlineData(TrayState.NoMonitoring)]
    public void Jeder_Zustand_hat_ein_Symbol(TrayState state) => UiThread.Run(() =>
    {
        using var icon = TrayIcons.Create(state);
        using var bitmap = icon.ToBitmap();

        Assert.Equal(32, bitmap.Width);
        // Die Mitte liegt auf dem gefüllten Kreis oder dem weißen Zeichen.
        Assert.Equal(255, bitmap.GetPixel(16, 16).A);
    });

    [Fact]
    public void Windows_nennt_OpenSentinel_als_Absender()
    {
        var program = Path.ChangeExtension(typeof(AppIdentity).Assembly.Location, ".exe");

        Assert.Equal("OpenSentinel", FileVersionInfo.GetVersionInfo(program).FileDescription);
    }

    [Fact]
    public void Der_Prozess_bekommt_die_Kennung_der_Verknuepfung()
    {
        Assert.Equal("OpenSentinel.UI", AppIdentity.AppUserModelId);
        Assert.True(AppIdentity.Apply());

        Assert.Equal(0, GetCurrentProcessExplicitAppUserModelID(out var id));
        Assert.Equal(AppIdentity.AppUserModelId, Marshal.PtrToStringUni(id));
        Marshal.FreeCoTaskMem(id);
    }

    [DllImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetCurrentProcessExplicitAppUserModelID(out nint appId);
}
