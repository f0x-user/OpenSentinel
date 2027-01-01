# OpenSentinel

Quelloffenes, rein lokales Überwachungssystem für Windows 10 und 11 (64 Bit). Es zeigt, welche Programme laufen, auf welche Dateien und Registry-Einträge sie zugreifen und mit welchen Servern sie kommunizieren, und meldet verdächtige Ereignisketten verständlich.

Ein Windows-Dienst zeichnet Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen auf und bewertet sie im Zusammenhang. Die Oberfläche, deutsch oder englisch, zeigt Warnungen, Prozesse und Zeitleiste und meldet neue Warnungen.

> **Version 1.0.0.** Getestet ist nur Windows 11. Der Installer ist nicht signiert, Windows warnt deshalb vor einem unbekannten Herausgeber. Der optionale Paketmitschnitt braucht ein selbst installiertes Npcap und ist standardmäßig aus. Blockierte Verbindungen werden nicht erfasst. OpenSentinel ersetzt keinen Virenschutz.

## Installieren

Voraussetzung: Windows 11, 64 Bit, und Administratorrechte für die Installation. .NET ist enthalten.

1. Von der [Release-Seite](https://github.com/f0x-user/OpenSentinel/releases) `OpenSentinel-1.0.0-setup.exe` und die `.sha256`-Datei laden.
2. Prüfsumme vergleichen, beide Werte müssen gleich sein:

   ```powershell
   Get-FileHash .\OpenSentinel-1.0.0-setup.exe
   Get-Content .\OpenSentinel-1.0.0-setup.exe.sha256
   ```

3. Installer starten. SmartScreen warnt eventuell: „Weitere Informationen“ → „Trotzdem ausführen“.
4. Auf Wunsch „Oberfläche mit Windows starten“ ankreuzen.

Danach läuft der Dienst automatisch, auch nach jedem Neustart. „OpenSentinel“ im Startmenü öffnet die Oberfläche. In den ersten 24 Stunden lernt OpenSentinel, welche Programme und Ziele üblich sind. Erst danach fließt in die Bewertung ein, ob etwas neu oder geändert ist.

**Aktualisieren oder reparieren:** Installer erneut starten, Einstellungen und Daten bleiben. **Entfernen:** Windows-Einstellungen → Apps → Installierte Apps. Die Deinstallation fragt, ob auch die Daten gelöscht werden sollen. Mehr dazu in [Installation.md](docs/Installation.md).

## Einstellungen

**In der Oberfläche** unter „Einstellungen“, gilt sofort und ohne Administratorrechte:

| Einstellung | Wirkung |
|---|---|
| Sprache, Design | Deutsch oder Englisch, „Modern“ oder „Klassisch“ |
| Mit Windows starten | startet die Oberfläche ausgeblendet im Infobereich. Der Dienst läuft unabhängig davon |
| Meldestufe | ab welcher Warnstufe Hinweise erscheinen. Gespeichert wird immer alles |
| Alle Daten exportieren | ZIP-Datei mit allen Daten, Windows fragt nach Administratorrechten |

**Im Dienst** nur als Administrator, damit kein Programm die Überwachung abschalten kann. Datei öffnen, ändern, Dienst neu starten:

```powershell
# in einer PowerShell als Administrator
notepad "C:\Program Files\OpenSentinel\Service\opensentinel.json"
Restart-Service OpenSentinel
```

| Schlüssel | Standard | Wirkung |
|---|---|---|
| `Storage` → `RetentionDays` | 7 | so viele Tage bleiben Daten gespeichert |
| `Storage` → `MaxTotalSizeMB` | 1024 | Obergrenze für alle Daten zusammen |
| `PacketCapture` → `Enabled` | `false` | Paketmitschnitt, braucht [Npcap](https://npcap.com) |
| `Analysis` → `AllowedSha256` | leer | Programme, denen Sie ausdrücklich vertrauen |
| `Interface` → `AllowedUserSid` | angemeldetes Konto | das eine Konto, das die Daten ansehen darf |

Alle Schlüssel und erlaubten Werte: [Konfiguration](docs/Installation.md#konfiguration). Startet der Dienst nach einer Änderung nicht, steht der Grund in der Ereignisanzeige unter Windows-Protokolle → Anwendung, Quelle „OpenSentinel“.

**Wo liegt was?**

| Ort | Inhalt |
|---|---|
| `C:\Program Files\OpenSentinel` | Programme und `Service\opensentinel.json` |
| `C:\ProgramData\OpenSentinel` | Datenbank und Archive, nur für Administratoren lesbar |
| `%LocalAppData%\OpenSentinel\ui.json` | Einstellungen der Oberfläche, entsteht bei der ersten Änderung |

## Administratorrechte

**Im Normalfall ist nichts zu tun:** Der Dienst hat immer alle nötigen Rechte. Die Oberfläche braucht keine und sollte ohne laufen. „Als Administrator ausführen“ funktioniert mit demselben Konto, zeigt aber nicht mehr an.

**Nur Administratoren sollen die Daten sehen:** Normalerweise können auch Programme, die unter Ihrem Konto laufen, die Daten über dieselbe Schnittstelle wie die Oberfläche abfragen. So schließen Sie das aus:

1. In `opensentinel.json` den Wert von `AllowedUserSid` leeren (`""`) und den Dienst neu starten. Die Überwachung läuft weiter, die Oberfläche zeigt dann „Keine Verbindung zum Dienst“, und Hinweise auf neue Warnungen entfallen.
2. Die Daten in einer PowerShell **als Administrator** ansehen:

   ```powershell
   cd "C:\Program Files\OpenSentinel\Service"
   .\OpenSentinel.Service.exe alerts                                  # Warnungen anzeigen
   .\OpenSentinel.Service.exe export --output "C:\Ordner\alles.zip"   # alle Daten speichern
   ```

Ein Update trägt bei leerem Wert wieder das angemeldete Konto ein, danach also erneut leeren. Wer die Oberfläche trotzdem nutzen will, trägt stattdessen die SID eines eigenen Administratorkontos ein (`whoami /user` in diesem Konto) und startet sie unter diesem Konto. Dieser Eintrag bleibt bei Updates erhalten.

**Den Dienst steuern** (PowerShell als Administrator):

```powershell
Get-Service OpenSentinel                              # Zustand, geht auch ohne Administratorrechte
Stop-Service OpenSentinel                             # Überwachung anhalten
Start-Service OpenSentinel
Set-Service OpenSentinel -StartupType Manual          # nicht mehr mit Windows starten; ein Update stellt das zurück
```

## Grundsätze

- **Lokal:** keine Telemetrie, keine Cloud, keine Benutzerkonten.
- **Nur beobachten:** beendet keine Programme und ändert keine Dateien oder Firewallregeln.
- **Keine Benutzereingaben:** keine Tastatur-, Bildschirm-, Mikrofon-, Kamera- oder Zwischenablageaufzeichnung.
- **Ehrlich:** Bekannte Lücken stehen in [Limitations.md](docs/Limitations.md).

## Bauen und testen

Voraussetzung: Windows und .NET SDK 10.0.400 oder neuer (10.0.x).

```powershell
dotnet build
dotnet test
./scripts/Build-Installer.ps1   # Installer nach artifacts/installer
```

Dienst und Oberfläche ohne Installer starten: [Aus dem Quellcode](docs/Installation.md#aus-dem-quellcode).

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [Architecture.md](docs/Architecture.md) | Aufbau und Komponenten |
| [SecurityModel.md](docs/SecurityModel.md) | Rechte, Schutz der Daten |
| [ThreatModel.md](docs/ThreatModel.md) | Angreifer, Bedrohungen, Gegenmaßnahmen |
| [Limitations.md](docs/Limitations.md) | Grenzen und offene Prüfungen |

Jede Komponente unter `src/` hat eine eigene `README.md`.

## Lizenz

[MIT](LICENSE). Die mitgelieferten Pakete und ihre Lizenzen stehen in [licenses/](licenses/THIRD-PARTY-NOTICES.txt).
