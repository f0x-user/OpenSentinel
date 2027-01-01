using System.Windows.Controls;
using CommunityToolkit.Mvvm.Input;
using H.NotifyIcon;
using H.NotifyIcon.Core;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UI.Shell;

/// <summary>Symbol im Infobereich mit Menü und Hinweisen.</summary>
internal sealed class TrayController : IDisposable
{
    private readonly TaskbarIcon _icon = new();
    private System.Drawing.Icon? _image;
    private TrayState? _state;
    private Guid? _hintAlert;

    public TrayController(Localizer text, Action open, Action warnings, Action<Guid> alert, Action exit)
    {
        var menu = new ContextMenu();
        var openItem = new MenuItem { Command = new RelayCommand(open) };
        var alertsItem = new MenuItem { Command = new RelayCommand(warnings) };
        var exitItem = new MenuItem { Command = new RelayCommand(exit) };
        menu.Items.Add(openItem);
        menu.Items.Add(alertsItem);
        menu.Items.Add(new Separator());
        menu.Items.Add(exitItem);
        text.Changed += Name;
        Name();
        _icon.ContextMenu = menu;
        _icon.DoubleClickCommand = new RelayCommand(open);
        _icon.TrayBalloonTipClicked += (_, _) =>
        {
            if (_hintAlert is { } id)
            {
                alert(id);
            }
            else
            {
                warnings();
            }
        };

        void Name()
        {
            openItem.Header = text["Tray.Open"];
            alertsItem.Header = text["Tray.Alerts"];
            exitItem.Header = text["Tray.Exit"];
        }
    }

    public void Update(TrayState state, string toolTip)
    {
        if (state != _state)
        {
            var previous = _image;
            _image = TrayIcons.Create(state);
            _icon.Icon = _image;
            previous?.Dispose();
            _state = state;
        }

        _icon.ToolTipText = toolTip.Length <= 127 ? toolTip : toolTip[..127];
        if (!_icon.IsCreated)
        {
            // Ohne Effizienzmodus, sonst drosselt Windows die Abfrage und damit die Warnungen.
            _icon.ForceCreate(enablesEfficiencyMode: false);
        }
    }

    public void Show(TrayHint hint)
    {
        _hintAlert = hint.AlertId;
        if (_icon.IsCreated)
        {
            _icon.ShowNotification(hint.Title, hint.Text, hint.IsSevere ? NotificationIcon.Error : NotificationIcon.Warning);
        }
    }

    public void Dispose()
    {
        _icon.Dispose();
        _image?.Dispose();
    }
}
