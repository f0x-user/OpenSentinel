using System.Windows;

namespace OpenSentinel.UI.Designs;

/// <summary>Gemeinsames Verhalten der Hauptfenster aller Designs.</summary>
public class MainWindowBase : Window
{
    private WindowState _shownState = WindowState.Normal;

    /// <summary>Zeigt das Fenster so groß wie vor dem Minimieren.</summary>
    public void Restore()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = _shownState;
        }
    }

    /// <summary>Lage und Zustand, vor dem Schließen zu lesen: Danach kennt das Fenster sie nicht mehr.</summary>
    public Placement CurrentPlacement() => new(
        // Maximiert oder minimiert gilt die Lage, in die das Fenster zurückkehrt.
        WindowState == WindowState.Normal ? new Rect(Left, Top, Width, Height) : RestoreBounds,
        // Minimiert ist das Fenster ohnehin ausgeblendet; das neue erscheint dann so groß wie zuvor.
        WindowState == WindowState.Minimized ? _shownState : WindowState,
        IsVisible,
        IsActive);

    /// <summary>Übernimmt Lage, Größe und Zustand des Fensters, das dieses ersetzt.</summary>
    public void TakeOver(Placement previous)
    {
        var bounds = previous.Bounds;
        if (!bounds.IsEmpty && !double.IsNaN(bounds.X) && !double.IsNaN(bounds.Width))
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            (Left, Top, Width, Height) = (bounds.X, bounds.Y, bounds.Width, bounds.Height);
        }

        _shownState = previous.State;
        WindowState = previous.State;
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

    public readonly record struct Placement(Rect Bounds, WindowState State, bool IsVisible, bool IsActive);
}
