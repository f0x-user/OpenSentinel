# OpenSentinel.UI

WPF user interface with a tray icon. Runs with normal user rights and communicates with the service only through the named pipe (`Connection/SentinelClient`). It opens no database and no network connection.

| Folder | Content |
|---|---|
| `ViewModels` | Overview, alerts, processes, timeline, settings, popup; testable without a window |
| `Designs` | `Classic` and `Modern`, each with its own views and colors; besides these, the selection and shared window behavior |
| `Shell` | Open windows and replace them on design change, notification area, icons, only one instance per session |
| `Settings` | `%LocalAppData%\OpenSentinel\ui.json` and autostart under `HKCU\...\Run` |

- Start: `OpenSentinel.UI.exe`, hidden with `--tray`. Minimizing and closing hide the window. Exit only via the menu in the notification area.
- Texts from the service can originate from other programs. They are cleaned before display (`DisplayText.Clean`).
- The display tests write screenshots with invented data to the folder in `OPENSENTINEL_SCREENSHOTS`.
