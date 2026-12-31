# Installation

Einen Installer gibt es erst mit Phase 9. Bis dahin lässt sich OpenSentinel nur aus dem Quellcode starten. **Diese Version überwacht Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen (Phase 4) und bewertet Verhaltensketten (Phase 5).** Blockierte Verbindungen sind nicht umgesetzt; Details in [Limitations.md](Limitations.md).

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

## Konfiguration

Die Datei `opensentinel.json` liegt neben der Programmdatei; Vorlage ist `config/opensentinel.json`. Änderungen gelten nach einem Neustart.

| Schlüssel unter `OpenSentinel:Storage` | Standard | Erlaubt |
|---|---|---|
| `RetentionDays` | 7 | 1–365 |
| `PacketCaptureRetentionHours` | 24 | 1–24 |
| `MaxTotalSizeMB` | 1024 | 100–102400 |
| `MaxLogFileSizeMB` | 50 | 1–1024, höchstens `MaxTotalSizeMB` |

| Schlüssel unter `OpenSentinel:PacketCapture` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | false | true/false |

Die Werte werden geprüft. `RetentionDays`, `PacketCaptureRetentionHours` und `MaxTotalSizeMB` wirken bereits; `MaxLogFileSizeMB` noch nicht. Bei ungültigen Werten, falschen Datentypen oder unbekannten Schlüsseln in diesen Abschnitten nennt der Dienst den Fehler und beendet sich mit Exit-Code 1.

| Schlüssel unter `OpenSentinel:Analysis` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | true | true/false; false schaltet die Verhaltensanalyse und die Modulsitzung aus |
| `AllowedSha256` | `[]` | Liste vollständiger SHA-256-Werte, je Eintrag genau 64 Hexzeichen |

Mit `AllowedSha256` vertraut der Benutzer einem Programm anhand seiner Prüfsumme. Der Dienst nennt die Anzahl beim Start im Protokoll. Das ist eine bewusste Ausnahme, keine Empfehlung; sie gilt nur für genau diese Datei.

## Optionaler Paketmitschnitt

Der Paketmitschnitt ist standardmäßig aus (`Enabled: false`). Er braucht Npcap, das der Benutzer selbst installiert; Npcap ist nicht Open Source und wird nicht mitgeliefert. Fehlt Npcap, warnt der Dienst, und alles andere läuft weiter.

Der Dienst warnt, wenn Npcap nicht auf Administratoren beschränkt ist. Er ändert diese Einstellung nie.

## Verhaltensanalyse und Befehl `alerts`

Warnungen erscheinen im Ereignisprotokoll des Dienstes, sobald sie mindestens Stufe „Mittel“ erreichen. Die Meldung enthält Stufe, Titel und eine Kennung, aber keine Pfade. Die Details sind nur über den Befehl `alerts` abrufbar:

```powershell
OpenSentinel.Service.exe alerts
```

Der Befehl braucht Administratorrechte, weil der Datenordner nur für SYSTEM und Administratoren zugänglich ist. Er gibt alle gespeicherten Warnungen aus, die älteste zuerst. Jede beginnt mit ihrer Kennung, dann folgen Titel, Stufe, Sicherheit der Einschätzung, Programm, Zeitraum, Begründung, Zeitleiste und Einschränkungen. Er startet weder Dienst noch Überwachung und legt keine Datenbank an. Ohne Daten endet er mit Exit-Code 0 und meldet „Keine Daten vorhanden.“. Bei einem Fehler, etwa fehlenden Rechten, endet er mit Exit-Code 1.

Das Lesen legt neben der Datenbank Dateien mit den Endungen `-shm` und `-wal` an, siehe [Limitations.md](Limitations.md#verhaltensanalyse-phase-5).
