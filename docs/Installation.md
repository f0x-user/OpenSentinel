# Installation

Einen Installer gibt es erst mit Phase 9. Bis dahin lässt sich OpenSentinel nur aus dem Quellcode starten. **Diese Version überwacht Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen, bewertet Verhaltensketten und zeigt die Ergebnisse in einer Oberfläche (Phase 6).** Blockierte Verbindungen sind nicht umgesetzt; Details in [Limitations.md](Limitations.md).

## Voraussetzungen

- Windows 10 oder 11, 64 Bit (entwickelt und getestet unter Windows 11)
- .NET SDK 10.0.400 oder neuer (10.0.x)
- Für den optionalen Paketmitschnitt: Npcap, siehe unten

## Starten

```powershell
dotnet build
dotnet run --project src/OpenSentinel.Service
dotnet run --project src/OpenSentinel.UI
```

Ohne Administratorrechte startet der Dienst mit einem Hinweis, überwacht nichts und legt keine Daten an.

Eine Registrierung als Windows-Dienst aus einem normalen Benutzerordner wird **nicht empfohlen**: Der Dienst liefe mit hohen Rechten, während jedes Programm des Benutzers seine Dateien austauschen könnte.

## Oberfläche einrichten

Die Oberfläche läuft mit normalen Rechten. Der Dienst gibt seine Daten nur an ein einziges, eingetragenes Konto weiter.

1. Kennung (SID) des Kontos anzeigen, das die Oberfläche benutzt: `whoami /user`
2. Die Kennung in der `opensentinel.json` **neben der Programmdatei des Dienstes** eintragen:

   ```json
   "Interface": {
     "AllowedUserSid": "S-1-5-21-…"
   }
   ```

3. Den Dienst mit Administratorrechten neu starten.
4. `OpenSentinel.UI.exe` als dieses Konto starten, nicht als Administrator.

Ohne Eintrag legt der Dienst keinen Zugang an, und die Oberfläche meldet „Keine Verbindung zum Dienst“. Gruppen und eingebaute Konten erhalten nie Zugang.

- **Minimieren** und **Schließen** blenden das Fenster aus, es bleibt das Symbol im Infobereich. Windows 11 zeigt es eventuell erst hinter dem Pfeil „Ausgeblendete Symbole“. **Beenden** geht über das Menü im Infobereich.
- `OpenSentinel.UI.exe --tray` startet ausgeblendet. Der Autostart lässt sich in den Einstellungen einschalten und ist anfangs aus.
- **Sprache und Design** lassen sich in den Einstellungen ohne Neustart umschalten, die Sprache auch im Menü des Infobereichs.
- **Hinweise** erscheinen für neue Warnungen ab Mittel. Die **Meldestufe** in den Einstellungen ändert das von „nur Kritisch“ bis „alles“. Ab Hoch erscheint zusätzlich ein Popup, auf Stufe 1 nur bei Kritisch. In der Liste stehen immer alle Warnungen. Die Hinweise erscheinen nur, wenn Benachrichtigungen in Windows eingeschaltet sind (Einstellungen → System → Benachrichtigungen) und „Nicht stören“ aus ist. Sind sie für das Konto ausgeschaltet, weist die Oberfläche in Übersicht und Einstellungen darauf hin; ändern kann man das nur in Windows.
- **Als gesehen bestätigen** löscht nichts. Steigt die Stufe später, gilt die Warnung wieder als offen.
- Einstellungen des Dienstes zeigt die Oberfläche nur an.

Dienst und Oberfläche gehören in **getrennte Ordner**. Im selben Ordner fehlt dem Dienst eine Bibliothek, und er startet nicht.

## Konfiguration

Die Datei `opensentinel.json` liegt neben der Programmdatei; Vorlage ist `config/opensentinel.json`. Änderungen gelten nach einem Neustart.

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

Warnungen erscheinen im Ereignisprotokoll des Dienstes, sobald sie mindestens Stufe „Mittel“ erreichen. Die Meldung enthält Stufe, Titel und eine Kennung, aber keine Pfade. Die Details zeigen die Oberfläche und der Befehl `alerts`:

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
