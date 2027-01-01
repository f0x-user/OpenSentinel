# Bedrohungsmodell

Stand: Phase 8. Wird mit jeder Phase ergänzt. Umsetzungsstand der Maßnahmen: [SecurityModel.md](SecurityModel.md).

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
| T2 | Benutzerprogramm fragt Daten über die Pipe ab | Zugriffsliste und Vergleich der Benutzer-SID, keine entfernten Clients. **Restrisiko:** Programme unter demselben Konto lassen sich so nicht zuverlässig ausschließen |
| T3 | Fremder Prozess gibt sich als Dienst aus | Name unter einem Präfix, das nur Administratoren belegen können; Oberfläche prüft den Pipe-Besitzer |
| T4 | Präparierte Pipe-Nachricht greift den Dienst an | feste Nachrichtentypen, Größenlimit vor dem Reservieren, strikte Prüfung, Suchtext nur als Parameter |
| T5 | Austausch von Programm- oder Konfigurationsdateien | geschützter Installationsordner |
| T6 | Vorab angelegter Datenordner oder Verknüpfung lenkt Schreibzugriffe um | Besitzer und Rechte beim Start prüfen, Verknüpfungen ablehnen |
| T7 | Ereignisflut verdeckt eine Aktivität | getrennte Sitzungen, Verlustzähler, Meldung „Überwachungslücke“ |
| T8 | Irreführende Namen oder Pfade, auch mit Steuerzeichen | Hash und Signatur anzeigen, Texte vor der Anzeige bereinigen |
| T9 | Geheimnisse in Kommandozeilen gelangen in die Datenbank | Schwärzung, kurze Aufbewahrung |
| T10 | Kompromittierte Abhängigkeit | wenige Pakete, feste Versionen, Schwachstellenprüfung |
| T11 | Programm fälscht DNS-Ereignisse, um andere zu belasten | nur Ereignisse des Windows-DNS-Dienstes zählen, andere werden als Lücke gemeldet |
| T12 | Präpariertes Netzwerkpaket greift den Dienst an | Mitschnitt standardmäßig aus, eigener Leser mit festen Grenzen, Fehler je Paket abgefangen. **Restrisiko:** Fehler in Npcap selbst |
| T13 | Untergeschobene `wpcap.dll` läuft mit den Rechten des Dienstes | Laden nur mit absolutem Pfad aus `System32\Npcap` |
| T14 | Paketflut verdeckt einzelne Pakete | Flüsse zählen alles, eigene Grenze für Pakete mit DNS- oder TLS-Namen |
| T15 | Ein Ablauf wird auf mehrere Programme verteilt oder über lange Zeit gestreckt, damit keine Kette entsteht | Vorgänge über Eltern-Kind-Beziehung und Archivübergabe; umbenannte Werkzeuge über die Versionsressource erkannt. **Restrisiko:** Archivübergaben über mehr als 10 Minuten |
| T16 | Viele Warnungen verdrängen ältere oder überfluten das Protokoll | Obergrenzen je Stufe, Lückeneintrag bei Löschung, Meldungen je Warnung gedrosselt. Ab Hoch weichen bestätigte vor offenen und zuerst das Programm mit den meisten. **Restrisiko:** Bei wechselnden Programmpfaden können ältere Warnungen verschwinden |
| T17 | Ein vertrauenswürdiges Programm wird mitgestartet oder abgewartet, um eine Warnung zu senken | Herabstufung nur, wenn alle beteiligten Programme vertraut sind und die Belege noch vorliegen |
| T18 | Eine Prüfsummen-Ausnahme erweitert die Bewertung unbemerkt | Nur vollständige SHA-256-Werte; Ausnahmen werden beim Start im Protokoll gezählt. **Restrisiko:** Nutzer trägt den Wert eines fremden Programms ein |
| T19 | Namen oder Pfade täuschen oder gelangen ins Protokoll | Protokoll ohne Pfade, Ziele und Programmnamen; Steuerzeichen in Warnungstexten ersetzt |
| T20 | Eine präparierte Kommandozeile lässt die Musterprüfung zu lange laufen | Zeitlimit je Auswertung; Analyse startet bei einem Ausfall neu und vermerkt eine Lücke |
| T21 | Sehr große Prozessbäume verlangsamen die Überwachung | Obergrenzen von 5000 Prozessen je Vorgang und 20.000 je Analyse; Bewertung pausiert das Zehnfache ihrer Dauer |
| T22 | Programm belegt alle Verbindungen, sendet teure Abfragen oder trennt sofort wieder, um die Oberfläche auszusperren | Zeitgrenzen, höchstens 4 Verbindungen, Abbruch langer Abfragen, Ersatz einzelner Instanzen; die Überwachung läuft unabhängig davon. **Restrisiko:** Programme unter dem Benutzerkonto können die Oberfläche behindern |
| T23 | Programm bestätigt Warnungen, damit sie nicht auffallen | Bestätigen löscht nichts, gilt nur bis zur gesehenen Stufe und steht im Ereignisprotokoll (1604). **Restrisiko:** Die Warnung gilt als gesehen, obwohl der Benutzer sie nicht kennt |
| T24 | Flut von Bestätigungen oder falschen Nachrichten füllt das Protokoll oder hält die Überwachung auf | höchstens 5 Bestätigungen je Durchlauf, jede nur einmal protokolliert, Abweisungen höchstens einmal je Minute |
| T25 | Ein Programm erzeugt Massen an Ereignissen, damit seine Spuren wegen der Größengrenze gelöscht werden | Verdrängtes geht zuerst ins komprimierte Archiv, jeder Verlust steht mit Zeitraum in der Zeitleiste, offene Warnungen ab Hoch bleiben. **Restrisiko:** Bei sehr langer Flut werden auch die ältesten Archive gelöscht |
| T26 | Ein Programm lastet alle Kerne aus, damit Ereignisse verloren gehen | Dienst eine Prioritätsstufe über normal, Verluste stehen als Lücke. **Restrisiko:** Programme können ihre eigene Priorität ebenso erhöhen |
| T27 | Uhr wird zurückgestellt, damit Speichern oder Auswertung ruhen | Fristen gelten auch nach einem Uhrsprung als erreicht, Ereigniszeiten folgen der Systemuhr. Die Uhr stellen können nur Administratoren und Windows-Dienste |
| T28 | Ein Update rüstet bei einem installierten Programm eine Überwachung nach | Vergleich mit dem Verhalten vor dem Update, Meldung ab Mittel. **Restrisiko:** Überwacht das Programm von Anfang an, wartet es über 30 Tage oder nutzt es nur schon bekannte Ziele und Merkmale, bleibt es bei Niedrig oder Information |
| T29 | Viele niedrige Warnungen verdrängen wichtige, eine Flut neuer Ziele verdrängt die Vorgeschichte | eigene Obergrenzen je Stufe, Information je Programm nur einmal, eigenes Kontingent für gemerkte Merkmale |
| T30 | Ein Programm stellt die Meldestufe der Oberfläche herunter | betrifft nur Hinweise; Erkennung und Speicherung kennen die Stufe nicht, die Oberfläche zeigt die Zahl nicht gemeldeter Warnungen. **Restrisiko:** Hinweise lassen sich so unterdrücken |
| T31 | Ein Programm des Benutzers holt über den Export das ganze Nutzungsprofil ab | Export nur mit Adminrechten, Windows fragt je Export nach; keine Datenanfrage über die Pipe. **Restrisiko:** Die fertige Datei kann jedes Programm des Benutzers lesen |
| T32 | Der Export mit Adminrechten wird auf ein fremdes Ziel umgelenkt | nur neue Dateien auf lokalen Laufwerken, keine Verknüpfungen im Pfad, nie überschreiben |
| T34 | Das Programm des Dienstes wird ausgetauscht, bevor die Oberfläche es für den Export mit Adminrechten startet | Pfad nur über die geprüfte Pipe, nur `OpenSentinel.Service.exe` auf lokalen Laufwerken. Der Installer legt ihn nach `C:\Program Files`, wo normale Benutzer nichts ändern können. **Restrisiko:** Wer den Dienst selbst aus einem anderen Ordner startet, hat diesen Schutz nicht |
| T33 | Ein Programmname täuscht einen Warnungstext vor | fremde Angaben sind nur Werte, nie Kennung oder Vorlage |
