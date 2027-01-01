# OpenSentinel

Open-source monitoring for Windows 10 and 11 (64-bit) that stays entirely on your computer. It shows which programs are running, which files and registry entries they access and which servers they talk to, and it reports suspicious chains of events in plain language.

A Windows service records processes, files, registry, connections and DNS queries and evaluates them in context. The user interface, in English or German, shows alerts, processes and a timeline and notifies you of new alerts.

> **Version 1.0.0.** Only tested on Windows 11. The installer is not signed, so Windows warns about an unknown publisher. The optional packet capture needs Npcap, which you install yourself, and is off by default. Blocked connections are not recorded. The Windows event log entries are in German only. OpenSentinel does not replace antivirus software.

## Install

You need Windows 11, 64-bit, and administrator rights for the installation. .NET is included.

1. Download `OpenSentinel-1.0.0-setup.exe` and the `.sha256` file from the [releases page](https://github.com/f0x-user/OpenSentinel/releases).
2. Compare the checksum. Both values must be the same:

   ```powershell
   Get-FileHash .\OpenSentinel-1.0.0-setup.exe
   Get-Content .\OpenSentinel-1.0.0-setup.exe.sha256
   ```

3. Start the installer. SmartScreen may warn you: "More info" → "Run anyway".
4. If you like, select "Start the OpenSentinel window with Windows".

The service then runs automatically, also after every restart. "OpenSentinel" in the Start menu opens the user interface. During the first 24 hours, OpenSentinel learns which programs and destinations are usual. Only after that does the evaluation consider whether something is new or has changed.

**Update or repair:** run the installer again. Settings and data are kept. **Uninstall:** Windows Settings → Apps → Installed apps. The uninstaller asks whether to delete the data too. More in [Installation.md](docs/Installation.md).

## Settings

**In the user interface**, under "Settings". Changes take effect immediately and need no administrator rights:

| Setting | Effect |
|---|---|
| Language, Design | English or German, "Modern" or "Classic" |
| Start with Windows | starts the user interface hidden in the notification area. The service runs regardless |
| Notification level | the alert level from which you are notified. Everything is always stored |
| Export all data | ZIP file with all data. Windows asks for administrator rights |

**In the service**, only as an administrator, so that no program can turn monitoring off. Open the file, change it, restart the service:

```powershell
# in PowerShell, run as administrator
notepad "C:\Program Files\OpenSentinel\Service\opensentinel.json"
Restart-Service OpenSentinel
```

| Key | Default | Effect |
|---|---|---|
| `Storage` → `RetentionDays` | 7 | how many days data is kept |
| `Storage` → `MaxTotalSizeMB` | 1024 | upper limit for all data together |
| `PacketCapture` → `Enabled` | `false` | packet capture, needs [Npcap](https://npcap.com) |
| `Analysis` → `AllowedSha256` | empty | programs you explicitly trust |
| `Interface` → `AllowedUserSid` | signed-in account | the one account that may view the data |

All keys and allowed values: [Configuration](docs/Installation.md#configuration). If the service does not start after a change, Event Viewer shows the reason under Windows Logs → Application, source "OpenSentinel".

**Where things are**

| Location | Content |
|---|---|
| `C:\Program Files\OpenSentinel` | programs and `Service\opensentinel.json` |
| `C:\ProgramData\OpenSentinel` | database and archives, readable by administrators only |
| `%LocalAppData%\OpenSentinel\ui.json` | settings of the user interface, created with the first change |

## Administrator rights

**Normally there is nothing to do:** the service always has the rights it needs. The user interface needs none and should run without them. "Run as administrator" works with the same account but shows nothing more.

**If only administrators should see the data:** by default, programs running under your account can query the data through the same channel as the user interface. To prevent that:

1. In `opensentinel.json`, empty the value of `AllowedUserSid` (`""`) and restart the service. Monitoring continues. The user interface then shows "No connection to the service", and you are no longer notified of new alerts.
2. View the data in PowerShell **run as administrator**:

   ```powershell
   cd "C:\Program Files\OpenSentinel\Service"
   .\OpenSentinel.Service.exe alerts --language en
   .\OpenSentinel.Service.exe export --output "C:\Folder\all.zip" --language en
   ```

If the value is empty, an update enters the signed-in account again, so empty it again afterwards. If you still want to use the user interface, enter the SID of a separate administrator account instead (`whoami /user` in that account) and start the user interface under that account. Updates keep this entry.

**Control the service** (PowerShell, run as administrator):

```powershell
Get-Service OpenSentinel                              # status, also works without administrator rights
Stop-Service OpenSentinel                             # stop monitoring
Start-Service OpenSentinel
Set-Service OpenSentinel -StartupType Manual          # no longer start with Windows; an update reverts this
```

## Principles

- **Local:** no telemetry, no cloud, no user accounts.
- **Only observes:** does not stop programs and does not change files or firewall rules.
- **No user input:** does not record keyboard, screen, microphone, camera or clipboard.
- **Honest:** known gaps are listed in [Limitations.md](docs/Limitations.md).

## Build and test

You need Windows and the .NET SDK 10.0.400 or later (10.0.x).

```powershell
dotnet build
dotnet test
./scripts/Build-Installer.ps1   # installer in artifacts/installer
```

Start the service and the user interface without the installer: [From source](docs/Installation.md#from-source).

## Documentation

| Document | Content |
|---|---|
| [Installation.md](docs/Installation.md) | Installation, configuration, commands |
| [Limitations.md](docs/Limitations.md) | Limits, test results and open checks |
| [Architecture.md](docs/Architecture.md) | Structure and components |
| [SecurityModel.md](docs/SecurityModel.md) | Rights, protection of the data |
| [ThreatModel.md](docs/ThreatModel.md) | Attackers, threats, countermeasures |

Each component under `src/` has its own `README.md`. Comments in the source code are in German.

## License

[MIT](LICENSE). The included packages and their licenses are listed in [licenses/](licenses/THIRD-PARTY-NOTICES.txt).
