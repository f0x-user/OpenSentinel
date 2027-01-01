# OpenSentinel

Quelloffenes, rein lokales Überwachungssystem für Windows 10 und 11 (64 Bit). Es soll zeigen, welche Programme laufen, auf welche Dateien und Registry-Einträge sie zugreifen und mit welchen Servern sie kommunizieren, und verdächtige Ereignisketten verständlich melden.

> **Status: frühe Entwicklung (Phase 8b).** Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen werden überwacht und zu Verhaltensketten bewertet. Die Oberfläche zeigt Warnungen, Prozesse und Zeitleiste und meldet neue Warnungen. Der Speicherbedarf ist begrenzt, ältere Einträge wandern in komprimierte Archive. Getestet ist nur Windows 11. Der optionale Paketmitschnitt braucht ein selbst installiertes Npcap und ist standardmäßig aus. Blockierte Verbindungen sind nicht umgesetzt.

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
dotnet run --project src/OpenSentinel.UI        # Oberfläche, ohne Administratorrechte
```

Die Oberfläche zeigt erst Daten, wenn Ihr Konto beim Dienst eingetragen ist, siehe [Oberfläche einrichten](docs/Installation.md#oberfläche-einrichten).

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
