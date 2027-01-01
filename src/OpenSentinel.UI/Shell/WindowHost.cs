using System.ComponentModel;
using System.Windows;
using System.Windows.Markup;
using OpenSentinel.UI.Designs;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UI.Shell;

/// <summary>Hauptfenster und Popup im gewählten Design. Beim Wechsel bleiben die ViewModels und damit Seite und Auswahl.</summary>
internal sealed class WindowHost(MainViewModel viewModel, PopupViewModel popup, Design design)
{
    // Lage des ersetzten Hauptfensters, bis das neue entsteht.
    private MainWindowBase.Placement? _placement;

    public Design Design { get; private set; } = design;

    public MainWindowBase? MainWindow { get; private set; }

    public PopupWindowBase? PopupWindow { get; private set; }

    /// <summary>Beim Beenden darf sich das Hauptfenster schließen.</summary>
    public bool IsExiting { get; set; }

    /// <summary>Gleicht die Wörterbücher an Design und Farben von Windows an.</summary>
    public void ApplyDesign() => Design.Apply(Application.Current.Resources);

    public void Use(Design design)
    {
        if (design == Design)
        {
            return;
        }

        Design = design;

        // Erst die alten Fenster schließen, dann die Farben tauschen: Sonst stellt WPF sie noch auf das neue Design um.
        if (MainWindow is { } previous)
        {
            _placement = previous.CurrentPlacement();
            Detach(previous);
            previous.Close();
            MainWindow = null;
            viewModel.IsWindowVisible = false;
        }

        var hadPopup = PopupWindow is not null;
        PopupWindow?.CloseForReplacement();
        PopupWindow = null;

        ApplyDesign();

        // Ein ausgeblendetes Fenster entsteht erst beim nächsten Anzeigen: Nie angezeigte Fenster lösen ihre
        // Bindungen nicht auf.
        if (_placement is { IsVisible: true, IsActive: var active })
        {
            var window = Create();
            window.Show();
            if (active)
            {
                window.Activate();
            }
        }

        if (hadPopup)
        {
            UpdatePopup();
        }
    }

    public void ShowMainWindow()
    {
        ApplyDesign();
        var window = MainWindow ?? Create();
        window.Restore();

        // Kurz im Vordergrund halten: Windows erlaubt Activate allein nicht immer.
        window.Topmost = true;
        window.Activate();
        window.Topmost = false;
    }

    /// <summary>Zeigt oder schließt das Popup, je nachdem ob Warnungen anstehen.</summary>
    public void UpdatePopup()
    {
        if (popup.HasItems && PopupWindow is null)
        {
            ApplyDesign();
            var window = Design.CreatePopupWindow();
            window.DataContext = popup;
            PopupWindow = window;
            ApplyLanguage();
            window.Closed += (_, _) =>
            {
                if (PopupWindow == window)
                {
                    PopupWindow = null;
                }
            };
            window.Show();
        }
        else if (!popup.HasItems)
        {
            var window = PopupWindow;
            PopupWindow = null;
            window?.Close();
        }
    }

    // Nach dieser Angabe wählen Vorleseprogramme die Aussprache.
    public void ApplyLanguage()
    {
        var language = XmlLanguage.GetLanguage(Localizer.Current.Culture.Name);
        foreach (var window in new Window?[] { MainWindow, PopupWindow })
        {
            if (window is not null)
            {
                window.Language = language;
            }
        }
    }

    private MainWindowBase Create()
    {
        var window = Design.CreateMainWindow();
        window.DataContext = viewModel;
        if (_placement is { } placement)
        {
            window.TakeOver(placement);
            _placement = null;
        }

        MainWindow = window;
        ApplyLanguage();
        window.Closing += OnClosing;
        window.IsVisibleChanged += OnVisibleChanged;
        return window;
    }

    private void Detach(MainWindowBase window)
    {
        window.Closing -= OnClosing;
        window.IsVisibleChanged -= OnVisibleChanged;
    }

    // Schließen blendet nur aus; beendet wird über das Menü im Infobereich.
    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (!IsExiting)
        {
            e.Cancel = true;
            ((Window)sender!).Hide();
        }
    }

    private void OnVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        viewModel.IsWindowVisible = (bool)e.NewValue;
        if (viewModel.IsWindowVisible)
        {
            _ = viewModel.RefreshAsync();
        }
    }
}
