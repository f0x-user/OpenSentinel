using System.ComponentModel;
using System.Windows;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UI.Views;

/// <summary>Das Popup unten rechts. Es nimmt den Tastaturfokus nicht weg.</summary>
public partial class PopupWindow : Window
{
    private const double Gap = 16;

    public PopupWindow()
    {
        InitializeComponent();
        SizeChanged += (_, _) => Place();
    }

    // Schließen über das Fenster heißt „Später“.
    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (DataContext is PopupViewModel { HasItems: true } popup)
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
