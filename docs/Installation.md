# Installation

Einen Installer gibt es erst mit Phase 9. Bis dahin lässt sich OpenSentinel nur aus dem Quellcode starten. **Diese Version überwacht Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen (Phase 4).** Blockierte Verbindungen sind nicht umgesetzt; Details in [Limitations.md](Limitations.md).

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

## Optionaler Paketmitschnitt

Der Paketmitschnitt ist standardmäßig aus (`Enabled: false`). Er braucht Npcap, das der Benutzer selbst installiert; Npcap ist nicht Open Source und wird nicht mitgeliefert. Fehlt Npcap, warnt der Dienst, und alles andere läuft weiter.

Der Dienst warnt, wenn Npcap nicht auf Administratoren beschränkt ist. Er ändert diese Einstellung nie.
