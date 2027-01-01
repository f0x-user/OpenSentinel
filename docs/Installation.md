# Installation

## Voraussetzungen

- Windows 11, 64 Bit. Windows 10 ab Version 1607 sollte funktionieren, ist aber **nicht geprüft**.
- Administratorrechte für Installation, Update und Deinstallation. Die Oberfläche läuft danach ohne.
- .NET muss nicht installiert sein, es ist enthalten.
- Für den optionalen Paketmitschnitt: Npcap, siehe [unten](#optionaler-paketmitschnitt).

## Installieren

1. `OpenSentinel-<Version>-setup.exe` und die zugehörige `.sha256` von der [Release-Seite](https://github.com/f0x-user/OpenSentinel/releases) laden.
2. Prüfsumme vergleichen. Beide Werte müssen gleich sein:

   ```powershell
   Get-FileHash .\OpenSentinel-1.0.0-setup.exe -Algorithm SHA256
   Get-Content .\OpenSentinel-1.0.0-setup.exe.sha256
   ```

3. Den Installer starten. Er ist **nicht signiert**: Windows nennt in der Abfrage nach Administratorrechten einen unbekannten Herausgeber, und SmartScreen kann den Start zunächst verhindern („Weitere Informationen“ → „Trotzdem ausführen“). Das nur bestätigen, wenn die Prüfsumme stimmt.
4. Auf Wunsch „Oberfläche mit Windows starten“ ankreuzen. Die Auswahl lässt sich später in den Einstellungen der Oberfläche ändern.

Der Installer

- legt die Programme nach `C:\Program Files\OpenSentinel`. Ein anderer Ort ist nicht möglich, denn dort könnten Programme ohne Administratorrechte den Dienst austauschen;
- richtet den Windows-Dienst „OpenSentinel“ ein, der mit Windows startet und nach einem Absturz neu gestartet wird;
- erlaubt genau einem Konto, die Daten anzusehen: dem, das gerade an Windows angemeldet ist. Er zeigt es vor dem Start an. Das gilt auch, wenn ein anderes Konto die Administratorrechte bestätigt.

Der Dienst legt seine Daten in `C:\ProgramData\OpenSentinel` ab. Dort haben nur SYSTEM und Administratoren Zugriff.

**Ohne Fenster installieren:** `OpenSentinel-1.0.0-setup.exe /VERYSILENT /SUPPRESSMSGBOXES`, mit Autostart zusätzlich `/TASKS=autostart`, mit Protokoll `/LOG="C:\Pfad\setup.log"`. Exit-Code 0 heißt fertig, 100 heißt: installiert, aber der Dienst startet nicht.

## Aktualisieren und reparieren

Den neuen Installer über die vorhandene Installation starten, zur Reparatur denselben noch einmal. Einstellungen, Daten und Autostart bleiben. Während der Installation steht die Überwachung einige Sekunden still. Ältere Versionen lehnt der Installer ab.

OpenSentinel sucht nicht nach Updates. Auch Sicherheitsupdates für das enthaltene .NET kommen nur mit einer neuen Version.

Wurde der Installer mittendrin beendet, etwa durch einen Stromausfall, ihn einfach erneut starten.

## Deinstallieren

Über „Installierte Apps“ in den Windows-Einstellungen. Die Deinstallation fragt, ob auch Daten und Einstellungen gelöscht werden sollen:

- **Nein** (Vorauswahl): `C:\ProgramData\OpenSentinel`, `opensentinel.json` im Programmordner und `%LocalAppData%\OpenSentinel\ui.json` bleiben, eine neue Installation übernimmt sie.
- **Ja:** alles wird gelöscht. Liegen fremde Dateien im Datenordner, bleiben diese.

Ohne Fenster: `"C:\Program Files\OpenSentinel\unins000.exe" /VERYSILENT`. Die Daten bleiben dann, außer mit `/DELETEDATA=1`.

## Oberfläche

Die Oberfläche läuft mit normalen Rechten. Der Dienst gibt seine Daten nur an das eine eingetragene Konto weiter. Es steht in `C:\Program Files\OpenSentinel\Service\opensentinel.json`:

```json
"Interface": {
  "AllowedUserSid": "S-1-5-21-…"
}
```

Die Kennung (SID) eines Kontos zeigt dort `whoami /user`. Um das Konto zu wechseln, die Datei als Administrator ändern und den Dienst neu starten. Ohne Eintrag legt der Dienst keinen Zugang an, und die Oberfläche meldet „Keine Verbindung zum Dienst“. Gruppen und eingebaute Konten erhalten nie Zugang.

- **Minimieren** und **Schließen** blenden das Fenster aus, es bleibt das Symbol im Infobereich. Windows 11 zeigt es eventuell erst hinter dem Pfeil „Ausgeblendete Symbole“. **Beenden** geht über das Menü im Infobereich.
- `OpenSentinel.UI.exe --tray` startet ausgeblendet. Den Autostart schaltet die Einstellungsseite ein und aus.
- **Sprache und Design** lassen sich in den Einstellungen ohne Neustart umschalten, die Sprache auch im Menü des Infobereichs.
- **Hinweise** erscheinen für neue Warnungen ab Mittel. Die **Meldestufe** in den Einstellungen ändert das von „nur Kritisch“ bis „alles“. Ab Hoch erscheint zusätzlich ein Popup, auf Stufe 1 nur bei Kritisch. In der Liste stehen immer alle Warnungen. Die Hinweise erscheinen nur, wenn Benachrichtigungen in Windows eingeschaltet sind (Einstellungen → System → Benachrichtigungen) und „Nicht stören“ aus ist. Sind sie für das Konto ausgeschaltet, weist die Oberfläche in Übersicht und Einstellungen darauf hin; ändern kann man das nur in Windows.
- **Als gesehen bestätigen** löscht nichts. Steigt die Stufe später, gilt die Warnung wieder als offen.
- Einstellungen des Dienstes zeigt die Oberfläche nur an.

## Konfiguration

Die Datei `opensentinel.json` liegt neben der Programmdatei des Dienstes und lässt sich nur mit Administratorrechten ändern; Vorlage ist `config/opensentinel.json`. Änderungen gelten nach einem Neustart des Dienstes (`Restart-Service OpenSentinel` als Administrator).

| Schlüssel unter `OpenSentinel:Storage` | Standard | Erlaubt |
|---|---|---|
| `RetentionDays` | 7 | 1–365 |
| `PacketCaptureRetentionHours` | 24 | 1–24 |
| `MaxTotalSizeMB` | 1024 | 100–102400 |
| `MaxLogFileSizeMB` | 50 | 1–1024, höchstens `MaxTotalSizeMB` |

`MaxTotalSizeMB` begrenzt Datenbank und Archive zusammen. `MaxLogFileSizeMB` begrenzt eine einzelne Archivdatei; wirksam ist höchstens ein Zwanzigstel von `MaxTotalSizeMB`.

| Schlüssel unter `OpenSentinel:PacketCapture` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | false | true/false |

Die Werte werden geprüft. Bei ungültigen Werten, falschen Datentypen oder unbekannten Schlüsseln in diesen Abschnitten nennt der Dienst den Fehler und beendet sich mit Exit-Code 1.

| Schlüssel unter `OpenSentinel:Analysis` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | true | true/false; false schaltet die Verhaltensanalyse und die Modulsitzung aus |
| `AllowedSha256` | `[]` | Liste vollständiger SHA-256-Werte, je Eintrag genau 64 Hexzeichen |
| `ReportSignedSystemProfiling` | false | true/false; true meldet ausgelesene Computerdaten auch bei signierten Programmen als Warnung ab Niedrig (höchstens Mittel). Programme unter `C:\Windows` und in den Programmordnern bleiben ausgenommen. Die Oberfläche zeigt den Stand nur an |

| Schlüssel unter `OpenSentinel:Interface` | Standard | Erlaubt |
|---|---|---|
| `AllowedUserSid` | leer (kein Zugang) | SID genau eines Benutzerkontos |

Mit `AllowedSha256` vertraut der Benutzer einem Programm anhand seiner Prüfsumme. Der Dienst nennt die Anzahl beim Start im Protokoll. Das ist eine bewusste Ausnahme, keine Empfehlung; sie gilt nur für genau diese Datei.

## Archive lesen

Reicht `MaxTotalSizeMB` nicht für den ganzen Zeitraum, verschiebt der Dienst die ältesten Einträge in Dateien wie `archive-2026-12-31-000001.jsonl.gz` im Datenordner. Jede Zeile ist ein JSON-Objekt: `table` nennt die Tabelle, die übrigen Felder heißen wie deren Spalten, Zeiten stehen in UTC. Die Zahlen für Kategorien und Zustände erklärt die [README der Speicherkomponente](../src/OpenSentinel.Storage/README.md). Zum Entpacken eignet sich ein gzip-fähiges Programm wie 7-Zip oder PowerShell **7** mit Administratorrechten. **Nicht die Windows PowerShell 5.1:** Sie liest ohne Fehlermeldung nur den Anfang jeder Datei.

```powershell
$gzip = New-Object IO.Compression.GZipStream ([IO.File]::OpenRead("C:\ProgramData\OpenSentinel\archive-2026-12-31-000001.jsonl.gz")), ([IO.Compression.CompressionMode]::Decompress)
$reader = New-Object IO.StreamReader $gzip
while ($null -ne ($line = $reader.ReadLine())) { $line | ConvertFrom-Json }
$reader.Dispose()
```

Archive nicht an ungeschützte Orte kopieren: Sie zeigen, welche Programme, Dateien und Verbindungen benutzt wurden.

## Beschädigte Datenbank und volle Festplatte

Ist die Datenbank beschädigt, benennt der Dienst sie in `damaged-opensentinel.db` um und beginnt eine neue (Ereignis 1312). Frühere Einträge, Warnungen und der Lernstand fehlen darin, die Archive bleiben. Die Kopie zählt nicht zu `MaxTotalSizeMB` und wird nach `RetentionDays` gelöscht.

Ist der Speicher beim Start nicht verfügbar, etwa bei voller Festplatte, meldet der Dienst Ereignis 1307 und versucht es alle 30 Sekunden erneut. Sobald es klappt, folgt Ereignis 1311. Läuft die Festplatte im Betrieb voll, hält er Daten zurück (1306); was er verwerfen muss (1308), steht danach als Lücke in der Zeitleiste.

## Optionaler Paketmitschnitt

Der Paketmitschnitt ist standardmäßig aus (`Enabled: false`). Er braucht Npcap, das der Benutzer selbst installiert; Npcap ist nicht Open Source und wird nicht mitgeliefert. Fehlt Npcap, warnt der Dienst, und alles andere läuft weiter.

Pakete bleiben höchstens `PacketCaptureRetentionHours` gespeichert. Ist `MaxTotalSizeMB` erreicht, behält der Mitschnitt davon rund ein Zehntel; der übrige Verlauf reicht entsprechend kürzer zurück.

Der Dienst warnt, wenn Npcap nicht auf Administratoren beschränkt ist. Er ändert diese Einstellung nie.

## Verhaltensanalyse und Befehl `alerts`

Warnungen erscheinen im Windows-Ereignisprotokoll (Anwendung, Quelle „OpenSentinel“), sobald sie mindestens Stufe „Mittel“ erreichen. Die Meldung enthält Stufe, Titel und eine Kennung, aber keine Pfade. Die Details zeigen die Oberfläche und der Befehl `alerts`:

```powershell
OpenSentinel.Service.exe alerts
OpenSentinel.Service.exe alerts --language en
```

Ohne `--language` sind die Warnungen deutsch; vorhanden sind `de` und `en`. Eine unbekannte Sprache ist ein Fehler mit Exit-Code 1. Meldungen zum Befehl selbst bleiben deutsch.

Der Befehl braucht Administratorrechte, weil der Datenordner nur für SYSTEM und Administratoren zugänglich ist. Er gibt alle gespeicherten Warnungen aus, die älteste zuerst. Jede beginnt mit ihrer Kennung, dann folgen Titel, Stufe, Sicherheit der Einschätzung, Programm, Zeitraum, Begründung, Zeitleiste und Einschränkungen. Er startet weder Dienst noch Überwachung und legt keine Datenbank an. Ohne Daten endet er mit Exit-Code 0 und meldet „Keine Daten vorhanden.“. Bei einem Fehler, etwa fehlenden Rechten, endet er mit Exit-Code 1.

Das Lesen legt neben der Datenbank Dateien mit den Endungen `-shm` und `-wal` an, siehe [Limitations.md](Limitations.md#verhaltensanalyse-phase-5).

## Befehl `export`

Schreibt die gespeicherten Daten samt Archiven in eine neue ZIP-Datei. Die Oberfläche startet denselben Befehl, Windows fragt dabei nach Adminrechten.

```powershell
OpenSentinel.Service.exe export --output "D:\Sicherung\alles.zip"
OpenSentinel.Service.exe export --output "D:\Sicherung\programm.zip" --program "C:\Ordner\Programm.exe" --language en
```

Die Datei darf noch nicht existieren, der Ordner muss vorhanden sein und auf einem lokalen Laufwerk liegen. Sie enthält je Art eine JSONL-Datei, die Warnungen als Text (`alerts.txt`), die Archive und eine Übersicht (`summary.txt`, `summary.json`). Pakete und Änderungen der Einstellungen stehen nur im Gesamtexport.

| Exit-Code | Bedeutung |
|---|---|
| 0 | fertig |
| 1 | Fehler |
| 2 | keine Daten |
| 3 | kein Zugriff |
| 4 | Ziel unzulässig |
| 5 | Ziel existiert schon |
| 6 | weniger als 500 MB frei |
| 7 | abgebrochen |

## Aus dem Quellcode

Braucht das .NET SDK 10.0.400 oder neuer (10.0.x).

```powershell
dotnet build
dotnet run --project src/OpenSentinel.Service   # als Administrator
dotnet run --project src/OpenSentinel.UI        # ohne Administratorrechte
```

Ohne Administratorrechte startet der Dienst mit einem Hinweis, überwacht nichts und legt keine Daten an. Das Konto für die Oberfläche muss hier von Hand eingetragen werden, in der `opensentinel.json` neben der gebauten Programmdatei.

Den Installer baut `scripts/Build-Installer.ps1` nach `artifacts/installer`. Das Skript lädt dafür Inno Setup von GitHub und prüft dessen Prüfsumme. `scripts/Test-Installer.ps1` prüft ihn; es verändert das System und gehört in eine Sandbox oder VM.

**Nicht empfohlen** ist, den Dienst aus einem normalen Benutzerordner zu registrieren: Er liefe mit hohen Rechten, während jedes Programm des Benutzers seine Dateien austauschen könnte. Dienst und Oberfläche gehören außerdem in getrennte Ordner; im selben Ordner startet der Dienst nicht.
