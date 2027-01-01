# Sicherheitsmodell

Stand: Phase 8b. Die Spalte „Status“ zeigt, was bereits umgesetzt ist. Bedrohungen stehen in [ThreatModel.md](ThreatModel.md).

## Rechte

| Teil | Konto | Aufgabe |
|---|---|---|
| Dienst | LocalSystem | Ereignisse sammeln, auswerten, speichern |
| Oberfläche | angemeldeter Benutzer, nicht erhöht | anzeigen, Warnungen bestätigen |

## Maßnahmen

| Maßnahme | Status |
|---|---|
| Konfiguration nur aus dem Programmverzeichnis, nicht aus dem aktuellen Ordner | umgesetzt |
| Ungültige Konfiguration verhindert den Start | umgesetzt |
| Eigener Code bindet keine `System.Net`-Bibliotheken ein; Ausnahme ist der Datentyp `IPAddress` in ETW und Network | umgesetzt, durch Test gesichert |
| DNS-Ereignisse nur vom Windows-DNS-Dienst annehmen | umgesetzt |
| Paketmitschnitt standardmäßig aus, nur lesend, ohne Sendefunktionen | umgesetzt, durch Test gesichert |
| `wpcap.dll` nur aus dem Npcap-Ordner unter System32 laden | umgesetzt |
| Mitgeschnittene Kopfdaten höchstens 24 Stunden aufbewahren | umgesetzt |
| Warnung, wenn Npcap nicht auf Administratoren beschränkt ist | umgesetzt; die Einstellung wird nie geändert |
| Pakete mit bekannten Schwachstellen brechen den Build ab | umgesetzt |
| CI mit Leserechten und auf Commits festgelegten Actions | umgesetzt |
| Datenordner nur für SYSTEM und Administratoren | umgesetzt |
| Schwärzung bekannter Geheimnisse in Kommandozeilen | umgesetzt |
| Registry-Wertdaten und Paketinhalte nicht speichern (aus Paketen nur Kopfdaten, DNS-Namen und TLS-Servernamen) | umgesetzt |
| Fehler der Verhaltensanalyse stoppen weder Überwachung noch Speicherung | umgesetzt |
| Warnungen enthalten nur den Namen eines erkannten Befehlsmusters, nie die Kommandozeile | umgesetzt |
| Geladene Module werden bewertet, aber nicht gespeichert | umgesetzt |
| Von WMI-Abfragen nur Klassenname, PID und Zeiten weitergeben; Abfragetext und Benutzername weder speichern noch protokollieren | umgesetzt |
| Protokoll der Analyse ohne Pfade, Ziele und Programmnamen; Steuerzeichen in Warnungstexten ersetzt | umgesetzt |
| Ausnahmen per Prüfsumme nur mit vollständigem SHA-256 | umgesetzt |
| Warnungsspeicher mit festen Obergrenzen und Aufbewahrung; offene Warnungen ab Hoch weichen zuletzt | umgesetzt |
| Größengrenze für alle Daten zusammen, Verdrängtes wird vermerkt | umgesetzt |
| Archive im geschützten Datenordner, nur mit bereits geschwärzten Werten aus der Datenbank, gleiche Aufbewahrungsfrist | umgesetzt |
| Lesen über `alerts` ändert keine Daten | umgesetzt |
| Export nur mit Adminrechten, nur als neue Datei auf einem lokalen Laufwerk, ohne Verknüpfungen im Pfad; bei Fehler oder Abbruch bleibt keine Datei | umgesetzt, auch Abbruch und abgelehnte UAC-Abfrage praktisch geprüft |
| Pipe nur lokal, Zugriff über Benutzer-SID, Prüfung der Gegenstelle auf beiden Seiten | umgesetzt, durch Tests gesichert |
| Ohne eingetragenen Benutzer keine Pipe | umgesetzt |
| Oberfläche liest nur und bestätigt Warnungen, kann nichts abschalten oder löschen | umgesetzt |
| Protokoll geänderter Einstellungen: Vergleich beim Start, Name im Ereignisprotokoll (1800), alter und neuer Wert in der Datenbank | umgesetzt |
| Netzwerkfreiheit zur Laufzeit nachgewiesen | umgesetzt, zwei Stunden gemessen ([Limitations.md](Limitations.md#5-praktisch-geprüft)) |
| Installation nur nach `C:\Program Files\OpenSentinel`; keine Datei dort ist für normale Benutzer änderbar | umgesetzt, der Installer wird darauf geprüft |
| Zugang für das angemeldete Konto, nicht für das Konto, das die Administratorrechte bestätigt | umgesetzt, mit zwei Konten geprüft |
| Installer lädt nichts nach; Npcap wird nur erwähnt | umgesetzt |
| Löschen von Benutzerdateien bei der Deinstallation folgt keinen Verknüpfungen | umgesetzt, durch Tests gesichert |
| Installer signiert | **nein**, nur SHA-256-Prüfsumme ([Decisions.md](Decisions.md#14-konzept-für-phase-9)) |

## Pipe zwischen Dienst und Oberfläche

Der Dienst hat hohe Rechte und seine Daten ergeben ein Nutzungsprofil. Deshalb gilt die Oberfläche als nicht vertrauenswürdig: Jede Nachricht wird behandelt, als käme sie von einem Angreifer unter dem berechtigten Konto.

**Zugriff**, jede Stufe wirkt für sich:

1. **Name:** `\\.\pipe\ProtectedPrefix\Administrators\OpenSentinel`. Unter diesem Präfix können nur Administratoren und SYSTEM Pipes anlegen; ein normales Programm kann den Namen nicht vorab besetzen.
2. **Nur lokal:** `PIPE_REJECT_REMOTE_CLIENTS`. Eine Verweigerung für die Gruppe NETWORK allein genügt nicht: Im Versuch kam ein SMB-Zugriff auf den eigenen Rechnernamen trotzdem durch. Sie bleibt als zweite Sperre.
3. **Zugriffsliste:** SYSTEM und Administratoren voll, der eine berechtigte Benutzer nur Lesen und Schreiben, ohne das Recht, weitere Instanzen anzulegen. Keine Vererbung, sonst niemand.
4. **Prüfung der Gegenstelle:** Nach dem ersten Lesen stellt der Dienst die Benutzer-SID des Clients fest und vergleicht sie genau mit der eingetragenen. Gruppen werden dadurch nie akzeptiert, auch andere Administratoren nicht.
5. **Prüfung des Dienstes:** Die Oberfläche spricht nur mit einer Pipe, die SYSTEM oder den Administratoren gehört. Sie erlaubt dem Dienst nur, ihre Identität festzustellen (`Identification`), nicht, in ihrem Namen zu handeln.

Der berechtigte Benutzer steht als SID in `OpenSentinel:Interface:AllowedUserSid`. **Ohne Eintrag gibt es keine Pipe.**

**Nachrichten:**

- Länge (4 Byte) und JSON. Anfragen höchstens 16 KiB, Antworten höchstens 8 MiB; die Länge wird vor dem Reservieren von Speicher geprüft.
- Feste Liste von Anfragen. Unbekannte Typen, unbekannte oder doppelte Felder, fehlende Pflichtfelder und Werte außerhalb der Grenzen beenden die Verbindung.
- Höchstens 4 Verbindungen, je Verbindung eine Anfrage zur Zeit, feste Zeitgrenzen für Lesen, Datenbankabfragen und Schreiben.
- Suchtexte gehen nur als Parameter in die Datenbank, nie in den SQL-Text.

**Was die Oberfläche darf:** lesen und Warnungen als gesehen bestätigen. Sie kann weder die Konfiguration ändern noch Überwachung oder Dienst anhalten, noch Daten löschen. Einstellungen des Dienstes ändert nur, wer in seinen Programmordner schreiben darf. So kann ein Programm unter dem Benutzerkonto die Überwachung nicht über die Pipe abschalten.

**Bestätigen** nennt die Stufe, die der Benutzer gesehen hat. Ist die Warnung inzwischen höher, wird abgelehnt; steigt sie später, gilt sie wieder als offen. Jede Bestätigung steht mit Kennung im Ereignisprotokoll, und die Warnung bleibt erhalten.

**Restrisiko:** Programme unter demselben Konto können die Pipe ebenfalls benutzen, also Daten lesen, Warnungen bestätigen oder alle Verbindungen belegen. Sie können auch die Oberfläche beenden oder nachahmen. Windows bietet dagegen keine verlässliche Trennung.

## Was OpenSentinel nie tut

Eingaben, Bildschirm, Ton oder Zwischenablage aufzeichnen, TLS aufbrechen, Prozesse beenden oder manipulieren, Firewallregeln ändern, sich verstecken oder sich ohne Zustimmung aktualisieren.
