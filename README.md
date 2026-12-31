# OpenSentinel

Quelloffenes, rein lokales Überwachungssystem für Windows 10 und 11 (64 Bit). Es soll zeigen, welche Programme laufen, auf welche Dateien und Registry-Einträge sie zugreifen und mit welchen Servern sie kommunizieren, und verdächtige Ereignisketten verständlich melden.

> **Status: frühe Entwicklung (Phase 2).** Die Prozessüberwachung ist implementiert, aber noch nicht abgeschlossen: Die automatischen Tests mit echten ETW-Sitzungen (benötigen Administratorrechte) stehen noch aus. Dateien, Registry und Netzwerk werden **noch nicht überwacht**. Die Oberfläche zeigt die Daten noch nicht an.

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
dotnet run --project src/OpenSentinel.Service   # Dienst in der Konsole, Ende mit Strg+C
```

Mehr dazu in [Installation.md](docs/Installation.md).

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

[MIT](LICENSE)
