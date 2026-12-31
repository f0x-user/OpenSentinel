# Bedrohungsmodell

Stand: Phase 1. Wird mit jeder Phase ergänzt. Umsetzungsstand der Maßnahmen: [SecurityModel.md](SecurityModel.md).

## Schützenswert

- Die gesammelten Daten: Dateipfade, Kommandozeilen, DNS-Namen und Verbindungen ergeben ein genaues Nutzungsprofil.
- Die Rechte des Dienstes.
- Die Verlässlichkeit der Warnungen.

## Angreifer

| Angreifer | Im Schutzumfang? |
|---|---|
| Programm mit normalen Benutzerrechten | ja |
| Anderer Benutzer desselben PCs | ja |
| Manipuliertes Paket oder CI-Schritt | ja, soweit prüfbar |
| Programm mit Adminrechten | nein, kann den Dienst stoppen; wird nach Möglichkeit sichtbar gemacht |
| Kerneltreiber, Rootkit, physischer Zugriff | nein |

## Bedrohungen

| Nr. | Bedrohung | Geplante Maßnahme |
|---|---|---|
| T1 | Benutzerprogramm liest die Datenbank | Zugriffsrechte auf dem Datenordner |
| T2 | Benutzerprogramm fragt Daten über die Pipe ab | Beschränkung auf den berechtigten Benutzer. **Restrisiko:** Programme unter demselben Konto lassen sich so nicht zuverlässig ausschließen |
| T3 | Fremder Prozess gibt sich als Dienst aus | Oberfläche prüft den Pipe-Besitzer |
| T4 | Präparierte Pipe-Nachricht greift den Dienst an | feste Nachrichtentypen, Größenlimit, strikte Prüfung |
| T5 | Austausch von Programm- oder Konfigurationsdateien | geschützter Installationsordner |
| T6 | Vorab angelegter Datenordner oder Verknüpfung lenkt Schreibzugriffe um | Besitzer und Rechte beim Start prüfen, Verknüpfungen ablehnen |
| T7 | Ereignisflut verdeckt eine Aktivität | getrennte Sitzungen, Verlustzähler, Meldung „Überwachungslücke“ |
| T8 | Irreführende Namen oder Pfade, auch mit Steuerzeichen | Hash und Signatur anzeigen, Texte vor der Anzeige bereinigen |
| T9 | Geheimnisse in Kommandozeilen gelangen in die Datenbank | Schwärzung, kurze Aufbewahrung |
| T10 | Kompromittierte Abhängigkeit | wenige Pakete, feste Versionen, Schwachstellenprüfung |
