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
        first.OnShowRequested(shown.SetResult);

        using (var second = new SingleInstance(name))
        {
            Assert.True(first.IsFirst);
            Assert.False(second.IsFirst);
            second.SignalFirst();
        }

        await shown.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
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
}
