using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Threading;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.Shell;
using OpenSentinel.UI.ViewModels;
using OpenSentinel.UI.Views;

namespace OpenSentinel.UI;

public partial class App : Application, IDisposable
{
    private const string HiddenArgument = "--tray";

    private readonly CancellationTokenSource _stop = new();
    private SingleInstance? _instance;
    private SentinelClient? _poll;
    private SentinelClient? _action;
    private TrayController? _tray;
    private MainViewModel? _viewModel;
    private PopupViewModel? _popup;
    private MainWindow? _window;
    private PopupWindow? _popupWindow;
    private bool _exiting;
    private bool _reportingError;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandledException;

        _instance = new SingleInstance();
        if (!_instance.IsFirst && _instance.ShowFirst(TimeSpan.FromSeconds(5)))
        {
            Shutdown();
            return;
        }

        _poll = new SentinelClient();
        _action = new SentinelClient();
        var store = new UiSettingsStore(UiSettingsStore.DefaultPath);
        var text = Localizer.Current;
        text.Language = Localizer.Choose(store.Load().Language, CultureInfo.CurrentUICulture);
        text.Changed += ApplyLanguage;
        var settings = new SettingsViewModel(
            store, new RegistryAutostart(Environment.ProcessPath!), new RegistryWindowsNotifications(), text);
        _viewModel = new MainViewModel(_poll, _action, TimeProvider.System, settings);
        _popup = new PopupViewModel(_poll, TimeProvider.System, text);
        _tray = new TrayController(text, ShowMainWindow, ShowWarnings, ShowAlert, ExitApplication);

        var notifications = new NotificationCoordinator(_popup, () => settings.MinimumLevel);
        notifications.HintRequested += _tray.Show;
        // async void: Unerwartete Fehler landen so in der Meldung statt unbemerkt zu verschwinden.
        _viewModel.AlertsUpdated += async alerts => await notifications.UpdateAsync(alerts);
        _viewModel.PropertyChanged += (_, _) => _tray.Update(_viewModel.TrayState, _viewModel.ToolTip);
        _popup.PropertyChanged += (_, _) => UpdatePopup();
        _popup.DetailsRequested += ShowAlert;

        _tray.Update(_viewModel.TrayState, _viewModel.ToolTip);
        _instance.OnShowRequested(() => Dispatcher.BeginInvoke(() =>
        {
            ShowMainWindow();
            _instance.ConfirmShown();
        }));
        if (!_instance.IsFirst)
        {
            _tray.Show(new TrayHint(
                text["App.AlreadyRunningTitle"],
                text["App.AlreadyRunningText"],
                null, true));
        }

        if (!e.Args.Contains(HiddenArgument, StringComparer.OrdinalIgnoreCase))
        {
            ShowMainWindow();
        }

        _ = _viewModel.RunAsync(_stop.Token);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _stop.Cancel();
        Dispose();
        base.OnExit(e);
    }

    public void Dispose()
    {
        _tray?.Dispose();
        _poll?.Dispose();
        _action?.Dispose();
        _instance?.Dispose();
        _stop.Dispose();
        GC.SuppressFinalize(this);
    }

    private void ShowMainWindow()
    {
        if (_window is null)
        {
            _window = new MainWindow { DataContext = _viewModel };
            ApplyLanguage();
            _window.Closing += OnWindowClosing;
            _window.IsVisibleChanged += (_, _) =>
            {
                _viewModel!.IsWindowVisible = _window.IsVisible;
                if (_window.IsVisible)
                {
                    _ = _viewModel.RefreshAsync();
                }
            };
        }

        _window.Restore();

        // Kurz im Vordergrund halten: Windows erlaubt Activate allein nicht immer.
        _window.Topmost = true;
        _window.Activate();
        _window.Topmost = false;
    }

    private void ShowWarnings()
    {
        _viewModel!.SelectedPage = PageKind.Alerts;
        ShowMainWindow();
    }

    private void ShowAlert(Guid id)
    {
        _viewModel!.ShowAlert(id);
        ShowMainWindow();
    }

    // Schließen blendet nur aus; beendet wird über das Menü im Infobereich.
    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_exiting)
        {
            e.Cancel = true;
            _window!.Hide();
        }
    }

    private void UpdatePopup()
    {
        if (_popup!.HasItems && _popupWindow is null)
        {
            _popupWindow = new PopupWindow { DataContext = _popup };
            ApplyLanguage();
            _popupWindow.Closed += (_, _) => _popupWindow = null;
            _popupWindow.Show();
        }
        else if (!_popup.HasItems)
        {
            var window = _popupWindow;
            _popupWindow = null;
            window?.Close();
        }
    }

    // Nach dieser Angabe wählen Vorleseprogramme die Aussprache.
    private void ApplyLanguage()
    {
        var language = XmlLanguage.GetLanguage(Localizer.Current.Culture.Name);
        foreach (var window in new Window?[] { _window, _popupWindow })
        {
            if (window is not null)
            {
                window.Language = language;
            }
        }
    }

    private void ExitApplication()
    {
        _exiting = true;
        Shutdown();
    }

    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;

        // Ein Fehler beim Zeichnen wiederholt sich sonst in immer neuen Meldungen.
        if (!_reportingError)
        {
            _reportingError = true;
            MessageBox.Show(
                $"{Localizer.Current["App.Error"]}\n{DisplayText.Clean(e.Exception.Message)}",
                "OpenSentinel", MessageBoxButton.OK, MessageBoxImage.Error);
            _reportingError = false;
        }
    }
}
