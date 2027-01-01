# Architekturkonzept

Stand: 2027-01-01 (Phase 8). Beschreibt das geplante System. Umgesetzt sind bisher Dienst-Host, Konfiguration, Prozess-, Datei-, Registry- und Netzwerküberwachung, der optionale Paketmitschnitt, die Verhaltensanalyse, die Ablage mit Archiven und die Oberfläche; den Stand je Komponente nennt ihre `README.md`.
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

Sieben dauerhafte benannte Sitzungen und eine kurze beim Start, damit ein Ereignissturm bei Dateien keine Prozess- oder Netzwerkereignisse verdrängt:

| Sitzung | Quelle | Zweck |
|---|---|---|
| `OpenSentinel-System` | System Trace Provider (`Process`) als private Systemsitzung | Kommandozeile |
| `OpenSentinel-Core` | `Microsoft-Windows-Kernel-Process` | Prozesse |
| `OpenSentinel-Network` | `Microsoft-Windows-Kernel-Network`, `-DNS-Client` | Verbindungen, Bytes, DNS |
| `OpenSentinel-Volume` | `Microsoft-Windows-Kernel-File` | Dateien |
| `OpenSentinel-Registry` | System Trace Provider (`Registry`) als private Systemsitzung | Registry |
| `OpenSentinel-Modules` | `Microsoft-Windows-Kernel-Process`, Ereignis 5, Schlüsselwort 0x40 | geladene Bibliotheken, nur bei eingeschalteter Analyse |
| `OpenSentinel-Wmi` | `Microsoft-Windows-WMI-Activity`, Ereignis 11 | lokale WMI-Abfragen nach Computerdaten, nur bei eingeschalteter Analyse; weitergegeben werden nur Klassenname, PID, Startzeit und Zeit |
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
- Der Dienst läuft eine Prioritätsstufe über normal, damit die Verarbeitung auch bei ausgelasteten Kernen nachkommt. Sie wartet 3 s auf verspätete Prozessstarts, bei sehr vollem Puffer nicht mehr.
- Ereigniszeiten folgen der Systemuhr (`EventClock`), auch wenn diese umgestellt wird.
- Zugriffe werden je Prozess, Pfad und Minute zusammengefasst, bevor sie gespeichert werden.
- **Einzeln** gespeichert werden alle Änderungen und abgelehnten Zugriffe, jedes Öffnen oder Lesen von Zugangsdaten, das Öffnen und Lesen anderer Dateien außerhalb der Windows- und Programmordner sowie das Lesen überwachter Registry-Bereiche. Alles Übrige und die Zugriffe des Dienstes selbst stehen in einer Sammelzeile je Prozess und Minute.
- Bei vollem Puffer werden zuerst Datei- und Registry-Leseereignisse verworfen, Prozess- und Netzwerkereignisse zuletzt. Jeder Verwurf wird gezählt und angezeigt.
- Die TraceEvent-Dokumentation nennt rund 10.000 Ereignisse/s als Schwelle für spürbare Last (etwa 5 %). Gemessene Werte stehen in [Limitations.md](Limitations.md#5-praktisch-geprüft).

## 7. Speicher

- `%ProgramData%\OpenSentinel\`, Zugriff nur für SYSTEM und Administratoren.
- SQLite (Schema 9) im WAL-Modus mit genau einem Schreiber; Tabellen für Prozesse, Ereignisse, Verbindungen, Warnungen und Konfigurationsprotokoll.
- **Größengrenze:** `MaxTotalSizeMB` gilt für Datenbank, `-wal`, `-shm` und Archive zusammen. Wird es eng, wandern die ältesten Ereignisse und beendeten Prozesse in Archive und verschwinden aus der Datenbank. Frei gewordener Platz wird wiederverwendet und bei Bedarf zurückgegeben.
- **Archive:** `archive-JJJJ-MM-TT-NNNNNN.jsonl.gz`, je Datei ein UTC-Tag, zusammen höchstens ein Viertel der Grenze. Darüber wird die älteste Datei gelöscht. Pakete werden nicht archiviert, sondern gelöscht, an der Größengrenze aber erst oberhalb von einem Zehntel der Grenze.
- **Vermerke:** Verdrängtes und Gelöschtes steht als Überwachungslücke in der Zeitleiste, mit Anzahl und Zeitraum.
- Warnungen (`alerts`) und Lernstand (`baseline`) liegen ab Schema 4 in eigenen Tabellen, getrennt von normalen Ereignissen, damit die Bereinigung sie nicht mitlöscht. Warnungen haben eigene Obergrenzen (Abschnitt 10).
- Die Bereinigung läuft nach jedem Speichern über denselben Schreiber, in kurzen Schritten mit Zeitgrenze. Dadurch ist keine offene Transaktion betroffen, und die Überwachung stockt nicht. Begründungen in [Decisions.md](Decisions.md#11-ergänzungen-aus-phase-7).
- **Störungen:** `StoreOpener` öffnet die Ablage und ersetzt eine beschädigte Datenbank. Bei voller Festplatte hält der Dienst Daten zurück, höchstens 20.000 Prozesse und 100.000 Aktivitäten; was darüber verworfen wird, steht danach als Lücke. Eine Sperrdatei lässt je Datenordner nur einen Dienst zu.

## 8. Sicherheit und Datenschutz

- **Pipe:** nur lokal, Größenlimit je Nachricht, fester Satz geprüfter Anfragen, kein TCP-Port. Konzept und Restrisiken in [SecurityModel.md](SecurityModel.md#pipe-zwischen-dienst-und-oberfläche).
- **Berechtigung über die Benutzer-SID,** nicht über die Administratorengruppe: In einer nicht erhöhten Oberfläche ist diese Gruppe nur zum Ablehnen aktiv (auf dem Entwicklungssystem bestätigt). Der berechtigte Benutzer wird bei der Installation festgelegt.
- **Echtheit:** Die Oberfläche prüft, ob die Pipe dem Dienst gehört, damit kein anderer Prozess sie vortäuscht.
- **Registry-Inhalte:** Die Quelle liefert keine Wertdaten. Gespeichert werden nur Schlüssel, Wertname und Art des Zugriffs.
- **Kommandozeilen** können Passwörter oder Tokens enthalten. Bekannte Muster werden vor dem Speichern geschwärzt; das ist keine vollständige Garantie.
- **Keine Inhalte:** Dateiinhalte und Paket-Nutzdaten werden nicht gespeichert.
- **Netzwerkfreiheit:** Kein Code baut ausgehende Verbindungen auf. Die Signaturprüfung muss ohne Online-Sperrprüfung laufen, sonst würde Windows Sperrlisten abrufen. Folge: Widerrufene Zertifikate werden nicht sicher erkannt.
- **Nur beobachten:** keine Prozessbeendigung, keine Datei- oder Firewalländerung.

## 9. Dienst und Oberfläche

- Die Oberfläche fragt, der Dienst antwortet; er sendet nie von sich aus. Alle 3 s fragt sie den Status ab. Darin steht eine Kennung des Warnungsstands, Warnungen lädt sie nur bei einer Änderung.
- `RequestHandler` liest über eine eigene, nur lesende Datenbankverbindung (`HistoryReader`) mit 5 s Zeitgrenze. Bestätigungen gehen an die Verarbeitungsschleife, damit es bei einem Schreiber bleibt.
- Die Zeitleiste enthält Prozesse, Dateien, Registry, Verbindungen, DNS, Warnungen, Lücken und geänderte Einstellungen, höchstens 1000 Einträge je Abfrage. Sammelzeilen stehen nur beim Prozess.
- Warnungen erreichen die Oberfläche erst aus der Datenbank. Eine Benachrichtigung ohne gespeicherte Warnung gibt es daher nicht.
- **Meldestufe:** Sie steht nur in den Einstellungen der Oberfläche und bestimmt, welche Warnungen sie meldet. Der Dienst kennt sie nicht.
- **Sprache:** Der Dienst speichert und sendet Kennungen mit Werten (`LocalText`), erst die Anzeige macht daraus deutschen oder englischen Text. Umgeschaltet wird ohne Neustart.
- **Designs:** „Modern“ (Standard) und „Klassisch“ nutzen dieselben ViewModels und Texte, aber eigene Ansichten und Farben.
- **Export:** Er läuft nicht über die Pipe. Die Oberfläche startet den Befehl `export` des Dienstes mit Adminrechten, Windows fragt jedes Mal nach.

## 10. Verhaltensanalyse

Die Analyse (`OpenSentinel.Analysis`) fasst Beobachtungen zu **Vorgängen** zusammen und bewertet sie. Sie läuft im Dienst hinter einer eigenen Fehlergrenze (`AnalysisPipeline`): Ein Fehler erzeugt eine Lücke, der Analysezustand wird höchstens einmal je Minute neu aufgebaut.

**Vorgang:** ein Prozessbaum, verbunden mit anderen Bäumen, wenn ein Prozess ein Archiv schreibt und ein anderer es innerhalb von 10 Minuten liest. Kinder von geschützten oder vertrauten Prozessen gehören nicht zum Baum.

**Computerdaten:** Erkannt werden das Lesen gezielter Registry-Werte, WMI-Abfragen bestimmter Klassen und vom Vorgang gestartete Auskunftsprogramme (`systeminfo`, `ipconfig`, `whoami`, `net user` und andere), eingeteilt in Prozessor, Arbeitsspeicher, Firmware und Hardware, TPM, Benutzerkonten, Standort, Netzwerk, Sicherheitsstatus, virtuelle Maschine und Betriebssystem (`SystemDataClassifier`). Lesezugriffe geschützter Programme zählen nur als gestartete Auskunftsprogramme. Geschriebene Datendateien außerhalb geschützter Orte werden je Prozess begrenzt gemerkt.

**Vergleich nach Updates:** Für installierte und gültig signierte Programme außerhalb von `C:\Windows` merkt sich der Lernstand, welche Computerdaten, Ziele, Zugangsdaten und Dokumente sie nutzen und wann sie aktualisiert wurden. Kommt nach einem Update Verhalten erstmals hinzu, wird es als Niedrig oder Mittel gemeldet, bekanntes bleibt Information. Regeln in [Decisions.md](Decisions.md#vergleich-vor-und-nach-einem-update).

**Bewertung:** Merkmale zählen in einem Fenster von 10 Minuten; Fakten bleiben 15 Minuten gemerkt. Die Punkte je Merkmal sind unten aufgeführt.

| Stufe | Bedingung |
|---|---|
| Niedrig | ab 30 Punkte und mindestens ein Verhaltensmerkmal |
| Mittel | ab 45 Punkte, mindestens zwei Merkmale und ein Verhaltensmerkmal |
| Hoch | ab 70 Punkte, eine Kette und mindestens zwei Verhaltensmerkmale |
| Kritisch | ab 95 Punkte, eine Kette und mindestens vier Verhaltensmerkmale |

Ohne mindestens ein Verhaltensmerkmal bleibt die Stufe Information. Verhaltensmerkmale sind alle außer den Programmmerkmalen „Unbekanntes Programm“, „Neues Programm“ und „Geänderte Programmdatei“.

Begrenzungen senken die Stufe:
- Nur geschützte Programme: Information.
- Nur geschützte oder signierte Programme: höchstens Mittel. Ohne Zugangsdaten, Start aus einer Dokumentanwendung, Windows-Name am falschen Ort oder neues oder geändertes Programm: Information.
- Option `ReportSignedSystemProfiling` (Standard aus): Bei „Computerdaten ausgelesen“ gilt die Begrenzung auf Information für signierte Programme nicht, und die Stufe ist mindestens Niedrig. Höchstens Mittel bleibt; nur geschützte Programme bleiben bei Information.
- Ohne unbekanntes Programm, Zugriff auf Zugangsdaten, Start aus einer Dokumentanwendung und versteckten Befehl: höchstens Mittel.
- Ein wesentlicher Schritt ohne sichere Zuordnung zu einem Prozess oder mit ausstehender Programmprüfung: höchstens Mittel.
- Ein wesentlicher Schritt ohne exakte Zuordnung oder eine Lücke im Zeitraum: höchstens Hoch.

**Ketten:** Datenabfluss (Senden nach dem Lesen), Festsetzung (Start aus Dokument, unbekanntem Programm oder versteckter Befehl, Windows-Name am falschen Ort oder ungewöhnliche Bibliothek, dann Autostart oder Sicherheitseinstellung), Schutz abgeschaltet (Sicherheitseinstellung, dann Senden oder Autostart), Dokument führt Programm aus (Start aus Dokumentanwendung, dann Internetverbindung).

**Herabstufung:** Eine Warnung sinkt nur, wenn alle Programme, auf denen sie beruht, als vertraut gelten und ihre Belege noch im Fenster liegen. Ein später hinzukommendes Merkmal, das nicht im selben Fenster liegt, wird ohne Punkte ergänzt, damit nichts verloren geht.

| Merkmal | Punkte | Auslöser (vereinfacht) |
|---|---|---|
| Unbekanntes Programm | 15 | unsigniert, ungültig signiert oder nicht prüfbar |
| Neues Programm | 10 | Pfad und Hash erstmals innerhalb von 24 Stunden gesehen, nach Ablauf der Lernzeit |
| Geänderte Programmdatei | 10 | bekannter Pfad, neuer Hash innerhalb von 24 Stunden, nach Ablauf der Lernzeit |
| Viele persönliche Dateien gelesen | 20 | 20 verschiedene Dateien in 2 Minuten |
| Zugriff auf Zugangsdaten | 30 | Browser-Profile oder Windows-Tresor, von einem Programm, dem sie nicht gehören |
| Archiv nach dem Lesen | 15 | Archiv nach 5 gelesenen Dateien |
| Archiv an anderen Prozess übergeben | 10 | anderer Prozess liest das Archiv innerhalb von 10 Minuten |
| Computerdaten ausgelesen | 20 | mindestens 4 verschiedene Arten innerhalb von 2 Minuten im Vorgang |
| Computerdaten vermutlich in Datei gespeichert | 15 | danach, höchstens 5 Minuten später, schreibt ein Prozess des Vorgangs eine Datendatei oder ein Archiv |
| Senden nach dem Lesen | 30 | mindestens 1 MiB, oder 2 KiB und ein Viertel der gelesenen Bytes, an Internetadresse |
| Große Datenmenge gesendet | 10 | mindestens 10 MiB gesendet, mehr als doppelt so viel wie empfangen |
| Neues Ziel | 10 | Programm spricht Ziel erstmals an (nach Lernzeit) |
| Verbindung ohne Domain | 10 | Verbindung direkt zu einer Adresse, ohne Hostname |
| Viele Adressen ohne Domain | 15 | 20 Adressen ohne Domain in 5 Minuten |
| Internetverbindung nach Start aus Dokument | 25 | Verbindung ins Internet aus einem Start aus einer Dokumentanwendung |
| Start aus Dokumentanwendung | 35 | Office-, PDF- oder Mailprogramm startet Werkzeug oder unbekanntes Programm |
| Interpreter von unbekanntem Programm | 10 | Werkzeug von unbekanntem Programm gestartet |
| Versteckter oder kodierter Befehl | 10 | `certutil -urlcache`, PowerShell mit kodiertem Befehl oder verstecktem Fenster und Download |
| Name einer Windows-Komponente am falschen Ort | 30 | etwa `svchost` außerhalb des Windows-Ordners |
| Ungewöhnlich geladene Bibliothek | 15 | Bibliothek mit Systemnamen außerhalb der geschützten Ordner; bei `rundll32` und `regsvr32` auch eine aus einem Benutzerordner |
| Autostart geändert | 20 | Autostart-Eintrag, Dienst oder geplante Aufgabe mit Wert angelegt oder geändert |
| Sicherheitseinstellung geändert | 35 | Defender-, Firewall- oder Anmeldeeinstellung geändert |

**Ausgabe:** Warnungen stehen in `alerts` mit Zeitleiste, Einschränkungen und Kennung. Im Ereignisprotokoll erscheinen neue Warnungen ab Mittel und Anstiege; die Protokolltexte enthalten keine Pfade. Eine Warnung wird vorübergehend zurückgehalten, bis die Frist abgelaufen ist, und dann mit ihrem Stand gemeldet.

**Speicher:** Warnungen bleiben für Stufe Hoch und Kritisch 365 Tage, sonst `RetentionDays`. Es gibt höchstens 2000 Warnungen unter Hoch und 5000 ab Hoch sowie einen Anteil der Größengrenze (1/20 bzw. 1/5, mindestens 5 MiB). Eine Zeitleiste ist auf etwa 64 KiB begrenzt. Unter Hoch gehen beim Überschreiten die ältesten. Ab Hoch gehen zuerst bestätigte; offene verlieren zunächst nur ihre Zeitleiste und werden erst über der Höchstzahl gelöscht, zuerst beim Programm mit den meisten. Beides wird als Lücke vermerkt.
