using System.Globalization;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Designs;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.Shell;
using OpenSentinel.UI.ViewModels;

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
    private WindowHost? _windows;
    private bool _reportingError;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandledException;

        // Vor dem ersten Fenster, sonst gilt für Windows eine selbst gebildete Kennung.
        AppIdentity.Apply();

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
        var settings = new SettingsViewModel(
            store, new RegistryAutostart(Environment.ProcessPath!), new RegistryWindowsNotifications(), text);
        _viewModel = new MainViewModel(_poll, _action, TimeProvider.System, settings);
        var popup = new PopupViewModel(_poll, TimeProvider.System, text);
        _windows = new WindowHost(_viewModel, popup, Design.Find(settings.SelectedDesign.Id));
        _windows.ApplyDesign();
        text.Changed += _windows.ApplyLanguage;
        // Die Wahl kommt aus einer Liste im alten Fenster; erst wenn sie fertig ist, wird es ersetzt.
        settings.DesignChanged += id => Dispatcher.BeginInvoke(() => _windows.Use(Design.Find(id)));
        SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
        _tray = new TrayController(text, _windows.ShowMainWindow, ShowWarnings, ShowAlert, ExitApplication);

        var notifications = new NotificationCoordinator(popup, () => settings.MinimumLevel);
        notifications.HintRequested += _tray.Show;
        settings.PropertyChanged += (_, change) =>
        {
            if (change.PropertyName == nameof(SettingsViewModel.NotifyLevel))
            {
                notifications.ApplyMinimumLevel();
            }
        };
        // async void: Unerwartete Fehler landen so in der Meldung statt unbemerkt zu verschwinden.
        _viewModel.AlertsUpdated += async alerts => await notifications.UpdateAsync(alerts);
        _viewModel.PropertyChanged += (_, _) => _tray.Update(_viewModel.TrayState, _viewModel.ToolTip);
        popup.PropertyChanged += (_, _) => _windows.UpdatePopup();
        popup.DetailsRequested += ShowAlert;

        _tray.Update(_viewModel.TrayState, _viewModel.ToolTip);
        _instance.OnShowRequested(() => Dispatcher.BeginInvoke(() =>
        {
            _windows.ShowMainWindow();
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
            _windows.ShowMainWindow();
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
        // Das Ereignis ist statisch und hielte die Anwendung sonst fest.
        SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;
        _tray?.Dispose();
        _poll?.Dispose();
        _action?.Dispose();
        _instance?.Dispose();
        _stop.Dispose();
        GC.SuppressFinalize(this);
    }

    // Hell, dunkel oder hoher Kontrast können gewechselt haben. Fluent stellt sich zuerst um, darum nachrangig.
    private void OnUserPreferenceChanged(object sender, UserPreferenceChangedEventArgs e) =>
        Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () => _windows?.ApplyDesign());

    private void ShowWarnings()
    {
        _viewModel!.SelectedPage = PageKind.Alerts;
        _windows!.ShowMainWindow();
    }

    private void ShowAlert(Guid id)
    {
        _viewModel!.ShowAlert(id);
        _windows!.ShowMainWindow();
    }

    private void ExitApplication()
    {
        _windows!.IsExiting = true;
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
