using System.Windows;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UI.Designs;

/// <summary>Das Popup unten rechts: Platz und Verhalten beim Schließen, gleich in allen Designs.</summary>
public class PopupWindowBase : Window
{
    private const double Gap = 16;
    private bool _replaced;

    public PopupWindowBase() => SizeChanged += (_, _) => Place();

    /// <summary>Schließt, weil ein anderes Design das Fenster ersetzt; die Warnungen bleiben offen.</summary>
    public void CloseForReplacement()
    {
        _replaced = true;
        Close();
    }

    // Schließen über das Fenster heißt „Später“. Erst danach, denn das Verwerfen schließt ein noch offenes Fenster
    // selbst, und mitten im Schließen lässt WPF das nicht zu.
    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        if (!_replaced && DataContext is PopupViewModel { HasItems: true } popup)
        {
            popup.Later();
        }
    }

    private void Place()
    {
        var area = SystemParameters.WorkArea;
        Left = area.Right - ActualWidth - Gap;
        Top = area.Bottom - ActualHeight - Gap;
    }
}
