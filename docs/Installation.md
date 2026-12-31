# Installation

Einen Installer gibt es erst mit Phase 9. Bis dahin lässt sich OpenSentinel nur aus dem Quellcode starten. **Diese Version überwacht noch nichts.**

## Voraussetzungen

- Windows 10 oder 11, 64 Bit (entwickelt und getestet unter Windows 11)
- .NET SDK 10.0.400 oder neuer (10.0.x)

## Starten

```powershell
dotnet build
dotnet run --project src/OpenSentinel.Service
dotnet run --project src/OpenSentinel.UI
```

Ohne Administratorrechte startet der Dienst mit einem Hinweis.

Eine Registrierung als Windows-Dienst aus einem normalen Benutzerordner wird **nicht empfohlen**: Der Dienst liefe mit hohen Rechten, während jedes Programm des Benutzers seine Dateien austauschen könnte.

## Konfiguration

Die Datei `opensentinel.json` liegt neben der Programmdatei; Vorlage ist `config/opensentinel.json`. Änderungen gelten nach einem Neustart.

| Schlüssel unter `OpenSentinel:Storage` | Standard | Erlaubt |
|---|---|---|
| `RetentionDays` | 7 | 1–365 |
| `PacketCaptureRetentionHours` | 24 | 1–24 |
| `MaxTotalSizeMB` | 1024 | 100–102400 |
| `MaxLogFileSizeMB` | 50 | 1–1024, höchstens `MaxTotalSizeMB` |

Die Werte werden bereits geprüft, wirken aber erst mit der Speicherung ab Phase 2. Bei ungültigen Werten, falschen Datentypen oder unbekannten Schlüsseln in diesem Abschnitt nennt der Dienst den Fehler und beendet sich mit Exit-Code 1.
