using System.Windows;

namespace OpenSentinel.UI.Views;

public partial class MainWindow : Window
{
    private WindowState _shownState = WindowState.Normal;

    public MainWindow() => InitializeComponent();

    /// <summary>Zeigt das Fenster so groß wie vor dem Minimieren.</summary>
    public void Restore()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = _shownState;
        }
    }

    // Minimiert bleibt nur das Symbol im Infobereich, kein Eintrag in der Taskleiste.
    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        if (WindowState == WindowState.Minimized)
        {
            Hide();
        }
        else
        {
            _shownState = WindowState;
        }
    }
}
