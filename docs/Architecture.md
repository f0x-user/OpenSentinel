# Architekturkonzept

Stand: 2026-12-31 (Phase 4). Beschreibt das geplante System. Umgesetzt sind bisher Dienst-Host, Konfiguration, Prozess-, Datei-, Registry- und Netzwerküberwachung, der optionale Paketmitschnitt und eine einfache Ablage; den Stand je Komponente nennt ihre `README.md`.
Begründungen stehen in [Decisions.md](Decisions.md), Grenzen in [Limitations.md](Limitations.md).

## 1. Überblick

```mermaid
flowchart LR
  subgraph K[Windows]
    E1[ETW-Provider]
    E2[Npcap, optional]
  end
  subgraph S[OpenSentinel.Service - LocalSystem]
    C[Collector] --> N[Normalisierung und Prozesszuordnung]
    N --> Q[Begrenzte Puffer]
    Q --> A[Analyse]
    Q --> D[Speicher]
    A --> D
    D --> P[Pipe-Server]
  end
  subgraph U[OpenSentinel.UI - normale Benutzerrechte]
    V[Dashboard, Tray, Benachrichtigungen]
  end
  E1 --> C
  E2 --> C
  D --- F[(SQLite und JSONL)]
  P <-->|Named Pipe, nur lokal| V
```

Zwei Prozesse mit getrennten Rechten: Nur der Dienst ist privilegiert. Die Oberfläche öffnet weder ETW-Sitzungen noch die Datenbank, sondern spricht ausschließlich über die Pipe mit dem Dienst.

## 2. Komponenten

| Projekt | Aufgabe | Darf abhängen von |
|---|---|---|
| `OpenSentinel.Core` | Ereignismodell, Prozessidentität, Konfiguration, Schnittstellen, Pipe-Nachrichten | – |
| `OpenSentinel.ETW` | ETW-Sitzungen starten, beenden, überwachen; Verlustzähler | Core |
| `OpenSentinel.Process` | Prozessbaum, Hash, Signatur, Module | Core, ETW |
| `OpenSentinel.FileSystem` | Dateiereignisse, Auflösung Dateiobjekt → Pfad | Core, ETW |
| `OpenSentinel.Registry` | Registry-Ereignisse | Core, ETW |
| `OpenSentinel.Network` | Verbindungen, DNS, optional Paketmitschnitt | Core, ETW |
| `OpenSentinel.Analysis` | Korrelation, Regeln, Risikostufen | Core |
| `OpenSentinel.Storage` | SQLite, JSONL, Aufbewahrung | Core |
| `OpenSentinel.Notifications` | Aufbereitung und Anzeige von Warnungen | Core |
| `OpenSentinel.Service` | Host, verbindet alle Dienstkomponenten | alle außer UI, Notifications |
| `OpenSentinel.UI` | WPF, Tray | Core, Notifications |

`OpenSentinel.Process` fehlt in der Strukturvorgabe, obwohl jede Überwachungsfunktion eine eigene Komponente sein soll. Deshalb wurde es ergänzt.

## 3. ETW-Sitzungen

Fünf dauerhafte benannte Sitzungen und eine kurze beim Start, damit ein Ereignissturm bei Dateien keine Prozess- oder Netzwerkereignisse verdrängt:

| Sitzung | Quelle | Zweck |
|---|---|---|
| `OpenSentinel-System` | System Trace Provider (`Process`) als private Systemsitzung | Kommandozeile |
| `OpenSentinel-Core` | `Microsoft-Windows-Kernel-Process` | Prozesse |
| `OpenSentinel-Network` | `Microsoft-Windows-Kernel-Network`, `-DNS-Client` | Verbindungen, Bytes, DNS |
| `OpenSentinel-Volume` | `Microsoft-Windows-Kernel-File` | Dateien |
| `OpenSentinel-Registry` | System Trace Provider (`Registry`) als private Systemsitzung | Registry |
| `OpenSentinel-Inventory` | System Trace Provider, je Start zweimal kurz (rund 0,5 s) | Namen bereits offener Dateien und Schlüssel |

- Windows erlaubt höchstens 8 Systemsitzungen, zwei davon sind reserviert. OpenSentinel belegt dauerhaft zwei, beim Start kurz drei, und meldet verständlich, wenn keine frei ist.
- Der gemeinsam genutzte `NT Kernel Logger` wird nicht verwendet, weil das andere Werkzeuge stören kann.
- Nach einem Absturz können Sitzungen weiterlaufen. Der Dienst übernimmt oder beendet beim Start nur Sitzungen mit seinen eigenen Namen.
- `EventsLost` wird laufend gelesen. Verluste erscheinen als eigenes Ereignis „Überwachungslücke“ und senken die Sicherheit betroffener Bewertungen.

## 4. Prozessidentität

Eine PID allein ist nicht eindeutig: Im Versuch wurden PIDs nach nur 0,2 s neu vergeben. Interner Schlüssel: **PID + Erstellungszeit** (Auflösung 100 ns). Eine Boot-Kennung ist nicht nötig, weil die Zeit absolut ist.
`ProcessSequenceNumber` und `ParentProcessSequenceNumber` aus dem Startereignis (ab Version 3) werden zusätzlich gespeichert und für die Elternzuordnung bevorzugt.

Ablauf:
1. Sitzungen starten, danach über `CaptureState` den Bestand laufender Prozesse anfordern (Ereignis 15) und anhand des Schlüssels zusammenführen. Diese Reihenfolge vermeidet eine Lücke.
2. Startereignis legt den Prozess an; die Kommandozeile kommt aus der Systemsitzung und wird über PID und Zeit zugeordnet (Toleranz 50 ms, gemessener Abstand höchstens 0,053 ms).
3. Das Startereignis wird mit einem eigenen Leser ausgewertet, weil TraceEvent 4.0.2 alle Felder hinter `MandatoryLabel` auslässt, auch den Pfad.
4. SHA-256 und Signatur werden asynchron ermittelt. Der Hash wird jedes Mal neu berechnet, das Signaturergebnis je Pfad und Hash zwischengespeichert.
5. Beendete Prozesse bleiben 5 Minuten im Speicher, damit verspätete Ereignisse zugeordnet werden können.

### Dateien und Registry

- Datei- und Registry-Ereignisse nennen Pfade nur beim Öffnen oder Anlegen. Spätere Zugriffe werden über Objektadressen zugeordnet; für schon offene Objekte liefert `OpenSentinel-Inventory` die Namen.
- Schreibt Windows im Auftrag eines Programms (PID 4, etwa beim Kopieren), zählt der Prozess, der die Datei geöffnet hat, mit der Qualität `inferred`. Schreibvorgänge des Caches werden nicht doppelt gezählt.
- Ereignis 30 (`CreateNewFile`) wird nicht ausgewertet: Es wiederholt Ereignis 12, aber ohne eigenes Ergebnis.
- Löschen beim Schließen (`DELETE_ON_CLOSE`) hat kein eigenes Löschereignis. Gezählt wird es, wenn das letzte Handle schließt (Ereignis 13).

### Netzwerk

- **Verbindungen:** Die Prozess-ID stammt aus den Nutzdaten des Ereignisses, nicht aus dem Kopf. Verkehr wird je Prozess, Protokoll und Endpunktpaar zu einer Verbindung mit Bytezahlen zusammengefasst. Vor dem Dienststart geöffnete Verbindungen erscheinen ohne Startzeit.
- **DNS:** Ausgewertet werden die Ereignisse 3018 und 3020 des Windows-DNS-Dienstes, die den anfragenden Prozess nennen. Sie gelten nur, wenn der Ereigniskopf die Prozess-ID dieses Dienstes trägt. Andere werden verworfen und als Lücke `UntrustedEvents` gemeldet.
- **Hostname einer Verbindung:** abgeleitet aus den DNS-Antworten an denselben Prozess.
- **Paketmitschnitt:** standardmäßig aus. Npcap liest ohne Promiscuous-Modus höchstens 2048 Byte je Paket. Daraus entstehen Kopfdaten, die erste DNS-Frage und die unverschlüsselten Angaben des TLS-ClientHello; die Rohdaten werden danach verworfen.
- **Flüsse** zählen jedes gelesene Paket je Minute und Endpunktpaar. Einzeln gespeichert werden höchstens 2000 Pakete je Sekunde, dazu mit eigener Grenze gleicher Höhe die Pakete mit DNS- oder TLS-Namen.
- **Zuordnung:** Pakete tragen keine Prozess-ID. Sie werden beim Lesen über Protokoll, Endpunkte und Zeit mit den Verbindungen verknüpft und sind immer `inferred`.

## 5. Ereignismodell

Gemeinsame Felder: Zeit (UTC), Prozessschlüssel, Kategorie, Aktion, Ziel, Ergebnis, Bytezahl (falls bekannt), Quelle und **Zuordnungsqualität** (`exact`, `inferred`, `unknown`).

Dateizugriffe werden in drei Stufen unterschieden: *geöffnet*, *Leseanforderung beobachtet*, *Bytes angefordert*. „Inhalt gelesen“ behauptet das System nicht.

Bei Analyseaussagen wird getrennt ausgewiesen: Beobachtung, Ableitung, Hypothese.

## 6. Datenfluss und Last

- ETW-Rückrufe wandeln nur um und schreiben in begrenzte `Channel<T>`. Hash, Signatur und Datenbank laufen außerhalb.
- Zugriffe werden je Prozess, Pfad und Minute zusammengefasst, bevor sie gespeichert werden.
- **Einzeln** gespeichert werden alle Änderungen und abgelehnten Zugriffe, jedes Öffnen oder Lesen von Zugangsdaten, das Öffnen und Lesen anderer Dateien außerhalb der Windows- und Programmordner sowie das Lesen überwachter Registry-Bereiche. Alles Übrige und die Zugriffe des Dienstes selbst stehen in einer Sammelzeile je Prozess und Minute.
- Bei vollem Puffer werden zuerst Datei- und Registry-Leseereignisse verworfen, Prozess- und Netzwerkereignisse zuletzt. Jeder Verwurf wird gezählt und angezeigt.
- Die TraceEvent-Dokumentation nennt rund 10.000 Ereignisse/s als Schwelle für spürbare Last (etwa 5 %). Gemessene Werte stehen in [Limitations.md](Limitations.md#5-praktisch-geprüft).

## 7. Speicher

- `%ProgramData%\OpenSentinel\`, Zugriff nur für SYSTEM und Administratoren.
- SQLite im WAL-Modus mit genau einem Schreiber; Tabellen für Prozesse, Ereignisse, Verbindungen, Warnungen und Konfigurationsprotokoll.
- Warnungen und ihre Belege liegen getrennt von normalen Ereignissen, damit die Bereinigung sie nicht mitlöscht.
- Bereinigung läuft über denselben Schreiber und kollidiert dadurch nicht mit offenen Transaktionen.

## 8. Sicherheit und Datenschutz

- **Pipe:** nur lokal, Netzwerkanmeldungen abgewiesen, Größenlimit je Nachricht, strikt validierte Befehle. Kein TCP-Port.
- **Berechtigung über die Benutzer-SID,** nicht über die Administratorengruppe: In einer nicht erhöhten Oberfläche ist diese Gruppe nur zum Ablehnen aktiv (auf dem Entwicklungssystem bestätigt). Der berechtigte Benutzer wird bei der Installation festgelegt.
- **Echtheit:** Die Oberfläche prüft, ob die Pipe dem Dienst gehört, damit kein anderer Prozess sie vortäuscht.
- **Registry-Inhalte:** Die Quelle liefert keine Wertdaten. Gespeichert werden nur Schlüssel, Wertname und Art des Zugriffs.
- **Kommandozeilen** können Passwörter oder Tokens enthalten. Bekannte Muster werden vor dem Speichern geschwärzt; das ist keine vollständige Garantie.
- **Keine Inhalte:** Dateiinhalte und Paket-Nutzdaten werden nicht gespeichert.
- **Netzwerkfreiheit:** Kein Code baut ausgehende Verbindungen auf. Die Signaturprüfung muss ohne Online-Sperrprüfung laufen, sonst würde Windows Sperrlisten abrufen. Folge: Widerrufene Zertifikate werden nicht sicher erkannt.
- **Nur beobachten:** keine Prozessbeendigung, keine Datei- oder Firewalländerung.
