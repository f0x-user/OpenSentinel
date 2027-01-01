# Installation

## Requirements

- Windows 11, 64-bit. Windows 10 version 1607 or later should work but is **not tested**.
- Administrator rights for installation, update and uninstallation. The user interface then runs without them.
- .NET does not have to be installed; it is included.
- For the optional packet capture: Npcap, see [below](#optional-packet-capture).

## Install

1. Download `OpenSentinel-<version>-setup.exe` and its `.sha256` from the [releases page](https://github.com/f0x-user/OpenSentinel/releases).
2. Compare the checksum. Both values must be the same:

   ```powershell
   Get-FileHash .\OpenSentinel-1.0.0-setup.exe -Algorithm SHA256
   Get-Content .\OpenSentinel-1.0.0-setup.exe.sha256
   ```

3. Start the installer. It is **not signed**: when Windows asks for administrator rights, it names an unknown publisher, and SmartScreen may block the start at first ("More info" → "Run anyway"). Only confirm this if the checksum matches.
4. If you like, select "Start the OpenSentinel window with Windows". You can change this later in the settings of the user interface.

The installer

- puts the programs in `C:\Program Files\OpenSentinel`. No other folder is possible, because programs without administrator rights could replace the service there;
- sets up the Windows service "OpenSentinel", which starts with Windows and is restarted after a crash;
- allows exactly one account to view the data: the one currently signed in to Windows. It shows the account before it starts. This also applies if a different account confirms the administrator rights.

The service stores its data in `C:\ProgramData\OpenSentinel`. Only SYSTEM and administrators have access there.

**Install without a window:** `OpenSentinel-1.0.0-setup.exe /VERYSILENT /SUPPRESSMSGBOXES`. Add `/TASKS=autostart` to start the user interface with Windows and `/LOG="C:\Path\setup.log"` for a log. Exit code 0 means done. 100 means installed, but the service does not start.

## Update and repair

Run the new installer over the existing installation. To repair, run the same one again. Settings, data and the start with Windows are kept. Monitoring pauses for a few seconds during the installation. The installer rejects older versions.

OpenSentinel does not look for updates. Security updates for the included .NET also come only with a new version.

If the installer was interrupted, for example by a power failure, just run it again.

## Uninstall

Use "Installed apps" in the Windows settings. The uninstaller asks whether to delete data and settings too:

- **No** (preselected): `C:\ProgramData\OpenSentinel`, `opensentinel.json` in the program folder and `%LocalAppData%\OpenSentinel\ui.json` stay, and a new installation uses them again.
- **Yes:** everything is deleted. If the data folder contains other files, those stay.

Without a window: `"C:\Program Files\OpenSentinel\unins000.exe" /VERYSILENT`. The data then stays, except with `/DELETEDATA=1`.

## User interface

The user interface runs with normal rights. The service passes its data only to the one account entered in `C:\Program Files\OpenSentinel\Service\opensentinel.json`:

```json
"Interface": {
  "AllowedUserSid": "S-1-5-21-…"
}
```

`whoami /user` shows the identifier (SID) of the account it runs in. To switch to another account, change the file as an administrator and restart the service. Without an entry, the service provides no access, and the user interface reports "No connection to the service". Groups and built-in accounts never get access. How to view the data only as an administrator is described in the [README](../README.md#administrator-rights).

- **Minimize** and **Close** hide the window; the icon in the notification area stays. Windows 11 may show it only behind the "Show hidden icons" arrow. To **exit**, use the menu in the notification area.
- `OpenSentinel.UI.exe --tray` starts hidden. The settings page turns the start with Windows on and off.
- **Language and design** can be switched in the settings without a restart, the language also in the menu in the notification area.
- **Notices** appear for new alerts from Medium. The **notification level** in the settings changes this, from "Critical only" to everything. From High, a popup appears as well; at level 1 only for Critical. The list always contains all alerts. Notices only appear if notifications are turned on in Windows (Settings → System → Notifications) and "Do not disturb" is off. If they are turned off for the account, the user interface points this out in the overview and the settings; you can only change it in Windows.
- **Marking as seen** deletes nothing. If the level rises later, the alert counts as open again.
- The user interface only displays the settings of the service.

## Configuration

The file `opensentinel.json` is next to the program file of the service and can only be changed with administrator rights. The template is `config/opensentinel.json`. Changes take effect after the service is restarted (`Restart-Service OpenSentinel` as an administrator).

| Key under `OpenSentinel:Storage` | Default | Allowed |
|---|---|---|
| `RetentionDays` | 7 | 1–365 |
| `PacketCaptureRetentionHours` | 24 | 1–24 |
| `MaxTotalSizeMB` | 1024 | 100–102400 |
| `MaxLogFileSizeMB` | 50 | 1–1024, at most `MaxTotalSizeMB` |

`MaxTotalSizeMB` limits the database and the archives together. `MaxLogFileSizeMB` limits a single archive file; the effective maximum is one twentieth of `MaxTotalSizeMB`.

| Key under `OpenSentinel:PacketCapture` | Default | Allowed |
|---|---|---|
| `Enabled` | false | true/false |

The values are checked. If these sections contain invalid values, wrong data types or unknown keys, the service names the error and exits with exit code 1.

| Key under `OpenSentinel:Analysis` | Default | Allowed |
|---|---|---|
| `Enabled` | true | true/false; false turns off the behavior analysis and the module session |
| `AllowedSha256` | `[]` | list of complete SHA-256 values, exactly 64 hexadecimal characters per entry |
| `ReportSignedSystemProfiling` | false | true/false; true also reports signed programs that query computer details, as an alert from Low (at most Medium). Programs under `C:\Windows` and in the program folders remain exempt. The user interface only displays the current value |

| Key under `OpenSentinel:Interface` | Default | Allowed |
|---|---|---|
| `AllowedUserSid` | empty (no access); the installer enters the signed-in account | SID of exactly one user account |

With `AllowedSha256`, you trust a program based on its checksum. The service logs the number of entries when it starts. This is a deliberate exception, not a recommendation; it applies only to that exact file.

## Reading archives

If `MaxTotalSizeMB` is not enough for the whole period, the service moves the oldest entries to files such as `archive-2026-12-31-000001.jsonl.gz` in the data folder. Each line is a JSON object: `table` names the table, the other fields have the names of its columns, and times are in UTC. The [README of the storage component](../src/OpenSentinel.Storage/README.md) explains the numbers for categories and states. To unpack the files, use a program that supports gzip, such as 7-Zip, or PowerShell **7** with administrator rights. **Do not use Windows PowerShell 5.1:** it reads only the beginning of each file, without an error message.

```powershell
$gzip = New-Object IO.Compression.GZipStream ([IO.File]::OpenRead("C:\ProgramData\OpenSentinel\archive-2026-12-31-000001.jsonl.gz")), ([IO.Compression.CompressionMode]::Decompress)
$reader = New-Object IO.StreamReader $gzip
while ($null -ne ($line = $reader.ReadLine())) { $line | ConvertFrom-Json }
$reader.Dispose()
```

Do not copy archives to unprotected places: they show which programs, files and connections were used.

## Damaged database and full disk

If the database is damaged, the service renames it to `damaged-opensentinel.db` and starts a new one (event 1312). The new one lacks earlier entries, alerts and the baseline; the archives stay. The copy does not count toward `MaxTotalSizeMB` and is deleted after `RetentionDays`.

If storage is not available at startup, for example because the disk is full, the service logs event 1307 and tries again every 30 seconds. Once it succeeds, event 1311 follows. If the disk fills up during operation, the service holds data back (1306); whatever it has to discard (1308) appears as a gap in the timeline afterwards.

## Optional packet capture

Packet capture is off by default (`Enabled: false`). It needs Npcap, which you install yourself; Npcap is not open source and is not included. If Npcap is missing, the service logs a warning and everything else keeps running.

Packets are kept for at most `PacketCaptureRetentionHours`. When `MaxTotalSizeMB` is reached, the capture keeps about one tenth of it; the rest of the history then goes back correspondingly less far.

The service logs a warning if Npcap is not restricted to administrators. It never changes this setting.

## Behavior analysis and the `alerts` command

Alerts appear in the Windows event log (Application, source "OpenSentinel") once they reach at least level Medium. The entry contains the level, the title and an identifier, but no paths. The user interface and the `alerts` command show the details:

```powershell
OpenSentinel.Service.exe alerts
OpenSentinel.Service.exe alerts --language en
```

Without `--language`, the alerts are in German; `de` and `en` are available. An unknown language is an error with exit code 1. Messages about the command itself are always in German.

The command needs administrator rights, because only SYSTEM and administrators can access the data folder. It prints all stored alerts, oldest first. Each one starts with its identifier, followed by title, level, confidence, program, period, reasons, timeline and limitations. The command starts neither the service nor monitoring and does not create a database. Without data, it exits with exit code 0 and reports „Keine Daten vorhanden.“ ("No data available."). On an error, such as missing rights, it exits with exit code 1.

Reading creates files ending in `-shm` and `-wal` next to the database, see [Limitations.md](Limitations.md#behavior-analysis).

## The `export` command

Writes the stored data, including archives, to a new ZIP file. The user interface starts the same command, and Windows asks for administrator rights.

```powershell
OpenSentinel.Service.exe export --output "D:\Backup\all.zip"
OpenSentinel.Service.exe export --output "D:\Backup\program.zip" --program "C:\Folder\Program.exe" --language en
```

The file must not exist yet, and the folder must exist and be on a local drive. The ZIP file contains one JSONL file per type, the alerts as text (`alerts.txt`), the archives and a summary (`summary.txt`, `summary.json`). Packets and changes to settings are only part of the full export.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | error |
| 2 | no data |
| 3 | no access |
| 4 | destination not allowed |
| 5 | destination already exists |
| 6 | less than 500 MB free |
| 7 | canceled |

## From source

Needs the .NET SDK 10.0.400 or later (10.0.x).

```powershell
dotnet build
dotnet run --project src/OpenSentinel.Service   # as administrator
dotnet run --project src/OpenSentinel.UI        # without administrator rights
```

Without administrator rights, the service starts with a note, monitors nothing and creates no data. Here you have to enter the account for the user interface yourself, in the `opensentinel.json` next to the built program file.

`scripts/Build-Installer.ps1` builds the installer in `artifacts/installer`. The script downloads Inno Setup from GitHub for this and verifies its checksum. `scripts/Test-Installer.ps1` tests the installer; it changes the system and belongs in a sandbox or VM.

Registering the service from a normal user folder is **not recommended**: it would run with high privileges while any program of the user could replace its files. The service and the user interface also belong in separate folders; the service does not start from a shared one.
