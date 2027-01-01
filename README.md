# OpenSentinel

Quelloffenes, rein lokales Überwachungssystem für Windows 10 und 11 (64 Bit). Es zeigt, welche Programme laufen, auf welche Dateien und Registry-Einträge sie zugreifen und mit welchen Servern sie kommunizieren, und meldet verdächtige Ereignisketten verständlich.

Ein Windows-Dienst zeichnet Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen auf und bewertet sie im Zusammenhang. Die Oberfläche, deutsch oder englisch, zeigt Warnungen, Prozesse und Zeitleiste und meldet neue Warnungen.

> **Version 1.0.0.** Getestet ist nur Windows 11. Der Installer ist nicht signiert, Windows warnt deshalb vor einem unbekannten Herausgeber. Der optionale Paketmitschnitt braucht ein selbst installiertes Npcap und ist standardmäßig aus. Blockierte Verbindungen werden nicht erfasst. OpenSentinel ersetzt keinen Virenschutz.

## Installieren

Installer und Prüfsumme gibt es auf der [Release-Seite](https://github.com/f0x-user/OpenSentinel/releases). Schritte, Update und Deinstallation beschreibt [Installation.md](docs/Installation.md).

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
| [Decisions.md](docs/Decisions.md) | Technische Entscheidungen, Abhängigkeiten und Lizenzen |
| [SecurityModel.md](docs/SecurityModel.md) | Rechte, Schutz der Daten |
| [ThreatModel.md](docs/ThreatModel.md) | Angreifer, Bedrohungen, Gegenmaßnahmen |
| [Limitations.md](docs/Limitations.md) | Grenzen und offene Prüfungen |
| [Roadmap.md](docs/Roadmap.md) | Entwicklungsphasen |

Jede Komponente unter `src/` hat eine eigene `README.md` mit ihrem Stand.

## Lizenz

[MIT](LICENSE). Die mitgelieferten Pakete und ihre Lizenzen stehen in [licenses/](licenses/THIRD-PARTY-NOTICES.txt).
