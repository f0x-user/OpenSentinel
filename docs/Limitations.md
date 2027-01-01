# Grenzen und Risiken

Stand: 2027-01-01 (Phase 9). OpenSentinel macht Aktivitäten sichtbar. Es kann nicht garantieren, jeden Angriff zu erkennen, und ersetzt keinen Virenschutz.

## 1. Was die Quellen leisten

| Funktion | Einstufung | Grenze |
|---|---|---|
| Prozessstart und -ende | zuverlässig, solange keine Ereignisse verloren gehen | Vor dem Dienststart beendete Prozesse fehlen |
| Kommandozeile | eingeschränkt | Kann vom Prozess irreführend gewählt sein; für bereits laufende Prozesse separat zu ermitteln |
| Datei geöffnet, erstellt, gelöscht, umbenannt | weitgehend | Bis der Bestand beim Start geladen ist, können Pfade bereits offener Dateien fehlen |
| Datei gelesen | **eingeschränkt** | Zeigt Leseanforderungen, keinen Beweis für die Nutzung des Inhalts. Zugriffe über eingeblendete Dateien (Memory Mapping) erscheinen nicht zuverlässig als Lesevorgang des Prozesses |
| Datei verschoben | abgeleitet | Auf demselben Laufwerk ein Umbenennen, sonst Kopieren und Löschen |
| Registry | weitgehend | Nur Schlüssel, Wertname und Art des Zugriffs; Inhalt, Datentyp und Größe liefert die Quelle nicht |
| Geplante Aufgaben, Dienste | abgeleitet | Oft ändert ein Windows-Dienst im Auftrag eines anderen Programms; der Auslöser ist dann nicht direkt sichtbar |
| TCP- und UDP-Verbindungen | weitgehend | Proxy, VPN und lokale Vermittler verdecken das echte Ziel oder den Auslöser |
| Datenmengen | eingeschränkt | Nutzdaten der Transportebene, nicht die Bytes auf der Leitung |
| DNS-Namen | **eingeschränkt** | Programme mit eigenem DNS (z. B. DoH im Browser) umgehen den Windows-Client. Mehrere Domains können dieselbe IP nutzen |
| Paketmitschnitt | optional | Pakete tragen keine PID; Zuordnung über Adressen, Ports und Zeit |
| TLS | nur Metadaten | Inhalte sind verschlüsselt und werden nicht entschlüsselt. Der Servername ist nur sichtbar, wenn er unverschlüsselt übertragen wird; bei ECH nicht, bei QUIC nicht vorgesehen |

Verbindungsübersicht und Paketmitschnitt sind verschiedene Ebenen: Die erste zeigt, *wer* mit *wem* spricht, die zweite einzelne Pakete.

## 2. Grundsätzliche Grenzen

- ETW erfasst nicht jede Systemoperation und garantiert keine Zustellung. Bei Überlast gehen Ereignisse verloren.
- ETW liefert in Echtzeit mit Verzögerung, laut TraceEvent-Dokumentation typischerweise rund 3 Sekunden. „Sofortige“ Warnungen kommen entsprechend später.
- Software mit Admin- oder Kernelrechten kann ETW-Sitzungen beenden, den Dienst stoppen oder Daten fälschen. Ein beendeter Kollektor wird gemeldet, soweit er es noch kann.
- Aktivitäten vor dem Dienststart, etwa früh im Bootvorgang, fehlen.
- Innerhalb eines Browsers ist nicht erkennbar, welche Website oder Erweiterung eine Aktivität ausgelöst hat. Das betrifft auch KI-Dienste im Browser.
- Aktivitäten in WSL 2 oder virtuellen Maschinen sind nur von außen sichtbar.

### Prozessüberwachung (Phase 2)

- **Schwärzung:** Nur bekannte Muster. Nicht erkannt werden zum Beispiel `net user name kennwort`, `curl -u a:b`, `mysql -pGeheim` und kodierte Befehle (`-EncodedCommand`) sowie Werte ohne Anführungszeichen, die mit `-` beginnen.
- **Hash und Signatur** beschreiben die Datei zum Prüfzeitpunkt kurz nach dem Start. Wird sie dazwischen ausgetauscht, passt das Ergebnis nicht zum laufenden Programm.
- **Zwischenspeicher:** Der Hash wird bei jedem Start neu berechnet, nur das Signaturergebnis wird je Pfad und Hash wiederverwendet. Das kostet bei großen Programmen mehr Lesezugriffe. Während der Prüfung ist Schreiben gesperrt; nur eine schon vorher beschreibbar eingeblendete Datei (Memory Mapping) ließe sich noch gezielt hin und zurück ändern.
- **Signatur:** Prüfung nur offline, widerrufene Zertifikate werden nicht erkannt. „Gültig“ heißt vertrauenswürdige Kette, nicht harmlos. Eine veränderte Windows-Datei ohne eigene Signatur erscheint als „nicht signiert“, nicht als „verändert“.
- **Nicht geprüfte Dateien:** Netzwerkpfade, Pfade mit Verknüpfungen und nicht lokal vorhandene Cloud-Dateien werden nicht gelesen, weil das eine Netzwerkverbindung auslösen könnte. Über 4 GB, nach 30 s (bei großen Dateien länger) oder wenn ein anderes Programm die Datei zurückhält, bricht die Prüfung mit einem sichtbaren Fehler ab. Dateien über 64 MB haben eine eigene Warteschlange. Massenhafte Programmstarts können die Prüfung trotzdem verzögern; eine volle Warteschlange wird im Datensatz vermerkt.
- **Verlorenes Endereignis:** Der Prozess gilt bis zum nächsten Bestand als laufend. Noch ausstehende Dateiprüfungen gehen beim Beenden verloren.
- **Datenordner:** Besitzer und Verknüpfung werden nur am Ordner selbst geprüft, nicht an übergeordneten Ordnern eines selbst gewählten Pfads. Ein vorhandener Ordner, auf den weitere Konten Zugriff haben, wird abgelehnt.

### Datei- und Registry-Überwachung (Phase 3)

- **Lesen:** Gezählt werden Leseanforderungen und die gelieferten Bytes. Zugriffe über eingeblendete Dateien (Memory Mapping) fehlen. Ein gezähltes Lesen beweist nicht, dass das Programm den Inhalt verwendet hat.
- **Schreiben über eingeblendete Dateien** erscheint nicht als Schreibvorgang. Außerhalb der Windows- und Programmordner bleibt das Öffnen der Datei sichtbar, innerhalb steht es nur in der Sammelzeile. Ein Programm kann Änderungen so verbergen.
- **Attribute:** Änderungen an Attributen und an Zeitstempeln sind nicht unterscheidbar.
- **Kopieren** erscheint als Lesen und Erstellen, nicht als eigener Vorgang. Harte Verweise zählen als Erstellen.
- **Zuordnung:** Arbeitet Windows im Auftrag eines Programms, ist sie `inferred`. Das gilt auch für Zugriffe, die der Kernel kurz nach dem Prozessende noch in dessen Namen ausführt. Ändert ein Windows-Dienst etwas für ein anderes Programm, steht dort der Dienst.
- **Unbekannte Pfade:** In den ersten Sekunden nach dem Start kann bei Registry-Schlüsseln der Anfang fehlen, er wird dann als `?` gespeichert. Ob beim Laden des Bestands Einträge verloren gehen, ist nicht feststellbar.
- **Sammelzeilen** nennen keine Pfade. Wer nur liest und dabei in den Windows- und Programmordnern bleibt, ist nur an der Anzahl erkennbar, außer bei erkannten Zugangsdaten.
- **Kategorien** beruhen auf Pfad und Dateiname. Umbenannte, ungewöhnlich abgelegte oder über kurze 8.3-Namen geöffnete Zugangsdaten werden nicht als solche erkannt. Ein Obsidian-Vault wird erst erkannt, nachdem ein Zugriff auf dessen Ordner `.obsidian` gesehen wurde.
- **Programmbindung:** Sehr kurzlebige Programme sind bei der Prüfung oft schon beendet. Hash und Signatur gelten dann als nicht bestätigt.
- **Speicherbedarf:** Die Datenbank wächst bei hoher Dateiaktivität schnell, im Versuch um rund 12 MB in 20 s mit fortlaufenden Builds. `MaxTotalSizeMB` kann daher deutlich vor `RetentionDays` greifen; dann gilt [Speicherverwaltung](#speicherverwaltung-phase-7). Bei normaler Nutzung waren es rund 33 MB je Stunde; der Standard von 1024 MB reicht dann für etwa 30 Betriebsstunden.

### Netzwerküberwachung (Phase 4)

- **Blockierte Verbindungen:** Von der Firewall verworfene Versuche werden nicht eigens ausgewiesen. Die dafür vorgesehene WFP-Quelle ist nicht umgesetzt.
- **UDP** kennt keinen Verbindungsaufbau. Erstes und letztes Paket begrenzen den Zeitraum, die Richtung bleibt unbekannt.
- **Hostnamen** sind abgeleitet. Teilen sich mehrere Domains eine Adresse, kann der falsche Name erscheinen.
- **DNS:** Programme mit eigenem DNS umgehen die Quelle; ihre Verbindungen bleiben ohne Hostname. Bei mehreren Netzen kann dieselbe Anfrage mit zwei Ergebnissen erscheinen, zum Beispiel als erfolgreich und als abgebrochen (1223) oder unbeantwortet (1460).

### Paketmitschnitt (Phase 4, optional)

- **Umfang:** Nur IPv4 und IPv6 auf Ethernet-, Loopback- und IP-Adaptern. Loopback wird im normalen Betrieb nicht mitgeschnitten, Pakete mit VLAN-Kennung ebenfalls nicht.
- **Einzelne Pakete:** höchstens 2000 je Sekunde, zuzüglich höchstens 2000 mit DNS- oder TLS-Namen. Darüber zählen Pakete nur in den Flüssen. Gespeichert werden höchstens 500.000; bei voller Rate reicht das nur für rund vier Minuten.
- **TLS-Namen** fehlen bei ECH und QUIC, bei stark zerteiltem Verbindungsaufbau und wenn das ClientHello mehr als 2048 Byte in einem Segment belegt.
- **Zuordnung** zu Prozessen gelingt nur, wenn ETW dieselbe Verbindung gesehen hat. Im Versuch war das bei 94 von 118 TCP- und UDP-Flüssen der Fall.
- **Unbekannte Richtung:** Gehört keine der Adressen zum Adapter, steht die Quelle als „lokal“.
- **Neue Adapter** werden bis zu 30 s später erfasst. Kommt ein Adapter nach einem Ausfall zurück, fehlen so lange auch seine Adressen: Die Richtung seiner Pakete bleibt unbekannt, und als eigene Adresse kann die der Gegenstelle erscheinen.
- **Ausfall eines Adapters** startet den ganzen Mitschnitt neu, auch auf den übrigen. Gemessen wurden Lücken von 1 bis 2 s. Der Fehlertext von Npcap darin ist englisch.
- **Größengrenze:** Ist sie erreicht, behält der Mitschnitt rund ein Zehntel von `MaxTotalSizeMB`, geschätzt nach Zeilenzahl und Namenslänge. Bei vielen IPv6-Adressen kann es etwas mehr sein. Darüber werden die ältesten Pakete und Flüsse gelöscht.
- **Npcap** verarbeitet fremde Daten in einem Treiber eines Drittanbieters. Fehler darin kann OpenSentinel nicht abfangen.

### Verhaltensanalyse (Phase 5)

- **Flüchtiger Zustand:** Prozesse, Fakten und offene Vorgänge gehen bei einem Neustart verloren. Der Lernstand (24 Stunden) bleibt erhalten.
- **Zeitfenster:** Eine Archivübergabe verbindet Prozesse nur innerhalb von 10 Minuten. Ein Ablauf über mehr Zeit bildet keinen Vorgang. Bewertet werden 10 Minuten, Fakten bleiben 15 Minuten gemerkt.
- **Lernzeit:** In den ersten 24 Stunden fehlen die Merkmale „neues Programm“, „geändertes Programm“ und „neues Ziel“.
- **Netzziele:** Nur Adressen im Internet werden bewertet, nicht im lokalen Netz.
- **Bibliotheken:** Vor dem Start geladene Module fehlen. Ob ein Modul ausgewertet wird, entscheidet der Ort, nicht die Dateiendung.
- **Signierte und untergeschobene Programme:** Signierte schädliche Programme und untergeschobene Bibliotheken werden nur teilweise erkannt.
- **Nicht prüfbare Programme:** Unter Windows ordnet die Analyse ein Programm ohne Prüfergebnis nach seinem Ort ein. Außerhalb davon gilt es als nicht vertraut.
- **Skriptprogramme:** Node, Python, dotnet und ähnliche können Mittel auslösen, etwa wenn sie nach dem Packen Daten senden.
- **Befehlsmuster:** Erkannt werden nur `certutil` mit `-urlcache`, PowerShell mit kodiertem Befehl und PowerShell mit verstecktem Fenster und Download. Andere Befehle bleiben unbewertet.
- **Defender:** Änderungen an Windows Defender über WMI erscheinen als Änderung durch `MsMpEng`.
- **Größe:** Ein Vorgang umfasst höchstens 5000 Prozesse; darüber hinausgehende fehlen in der Bewertung.
- **Warnungsspeicher:** Viele Warnungen können ältere verdrängen, siehe [Speicherverwaltung](#speicherverwaltung-phase-7).
- **Lesen mit `alerts`:** Der Befehl legt `-shm`- und `-wal`-Dateien neben der Datenbank an.
- **Massenhafte Dateiänderungen:** Keine eigene Regel, etwa für Verschlüsselungsschadsoftware.
- **Computerdaten über Windows-Funktionen:** Wer direkt Funktionen wie `GlobalMemoryStatusEx`, `GetAdaptersAddresses`, `NetUserEnum`, `GetSystemFirmwareTable` oder die CPU-Anweisung `CPUID` nutzt, ist **nicht** sichtbar. Erkannt werden nur ausgewählte Registry-Werte, WMI-Klassen und Auskunftsprogramme. Schlüssel, die fast jedes Programm liest, fehlen absichtlich.
- **Computerdaten in Dateien:** Den Inhalt prüft OpenSentinel nicht. „Vermutlich gespeichert“ heißt nur, dass kurz danach eine Datendatei mit bekannter Endung geschrieben wurde. Andere Endungen, Dateien in geschützten Ordnern und das Senden ohne Zwischenspeichern zählen nicht.
- **Computerdaten, Zuordnung:** WMI-Abfragen ohne passende Startzeit des Prozesses und Abfragen von anderen Rechnern werden verworfen. Abfragen, die ein Dienst für ein Programm stellt, gehören dem Dienst. Auskunftsprogramme zählen nur, wenn ein nicht geschütztes und nicht signiertes Programm oder ein Werkzeug wie `cmd` sie startet; direkt aus dem Explorer oder von einem signierten Programm gestartet zählen sie nicht.
- **Computerdaten, Fehlalarme:** Inventar-, Diagnose- und Installationsprogramme lesen genau diese Angaben. Programme unter `C:\Windows` und in den Programmordnern melden allein nie eine Warnung, auch nicht mit `ReportSignedSystemProfiling`. In zwei Stunden normaler Nutzung erreichten sechs Programme die Schwelle von vier Arten, darunter ein Browser und ein Mailprogramm; alle lagen in diesen Ordnern. Signierte Programme an anderen Orten bleiben bei Information, außer die Option ist eingeschaltet; dann erscheinen sie als Niedrig oder Mittel, auch wenn derselbe Vorgang weitere Merkmale zeigt. Auskunftsprogramme, die ein signiertes Programm direkt startet, zählen auch dann nicht. `cmd` oder PowerShell mit Ausgabe in eine Datei können als Niedrig erscheinen.

### Vergleich nach Updates (Phase 8b)

- **Erste 24 Stunden:** Ohne Vorgeschichte ist kein Vergleich möglich. Jedes installierte Programm, das vier Arten Computerdaten liest, bekommt deshalb anfangs einmal eine Warnung Niedrig.
- **Dienst war aus:** Ein Update in dieser Zeit erkennt der Dienst nur an einem neuen Hash der Programmdatei. Wurde nur eine Bibliothek ausgetauscht, bleibt es unbemerkt.
- **Später Beginn:** Verhalten, das erst mehr als 30 Tage nach einem Update zum ersten Mal auftritt, gilt nicht als Folge des Updates.
- **Unbeobachtet Gleiches:** Nutzt ein Programm nach einem Update Ziele oder Daten, die es vorher schon kannte, ergibt das höchstens Information. Was es inhaltlich überträgt, ist nicht erkennbar.
- **Werkzeuge:** Programme wie `node`, `python` oder `powershell` werden nicht verglichen. Startet ein installiertes Programm sie mit einem Skript, zählen nur erkannte Auskunftsprogramme für das Programm.
- **Ziele ohne Namen** zählen zusammen als ein Ziel: Hat ein Programm schon früher Adressen ohne Domain angesprochen, fällt eine weitere nicht auf. Bei Anbietern, die viele Kunden unter einer Domain führen, unterscheidet der Vergleich nur bekannte wie `github.io`. Ab 20 Zielen merkt sich der Dienst keine weiteren; die Warnung zeigt höchstens 20 und nennt die Gesamtzahl. Kommt danach ein weiteres Ziel mit kleiner Übertragung hinzu, öffnet das eine bestätigte Warnung nicht wieder.
- **Verdrängung:** Außerhalb der Programmordner merkt sich der Dienst höchstens 500 Programme. Wer viele signierte Programme nacheinander startet, kann dort die Vorgeschichte anderer verdrängen. In der Datenbank gilt ab 100.000 Einträgen nur das Alter.

### Export (Phase 8b)

- **Kein Schutz nach dem Export:** Die ZIP-Datei können alle Programme des Benutzers lesen. Aufbewahrung und Größengrenze gelten für sie nicht.
- **Auswahl eines Programms:** Ereignisse ohne bekannten Prozess fehlen dann; `summary.txt` nennt ihre Anzahl. Die Auswahl gilt für alle Versionen eines Programms.
- **Doppelte Zeilen** sind möglich, wenn der Dienst während des Exports Daten ins Archiv verschiebt.
- **Abbruch:** Ist die Datenbank gesperrt, wirkt Strg+C erst nach bis zu 30 Sekunden. Endet der Prozess hart, entfernt Windows die halbe Datei kurz danach.
- **Ziel:** Namen mit `~` und folgender Ziffer werden abgelehnt, weil sie Kurznamen sein können. Auf dem Laufwerk müssen mindestens 500 MB frei bleiben.
- **Ohne laufenden Dienst** kann SQLite beim Lesen `-wal` und `-shm` neben der Datenbank anlegen.
- **Gleiche Version nötig:** Dienst und Oberfläche müssen gemeinsam aktualisiert werden, sonst verbinden sie sich nicht.

### Oberfläche (Phase 6)

- **Gleiches Benutzerkonto:** Programme unter dem berechtigten Konto können über die Pipe dasselbe wie die Oberfläche: Daten lesen, Warnungen bestätigen, Verbindungen belegen. Sie können die Oberfläche auch beenden oder nachahmen. Dienst und Überwachung laufen davon unabhängig weiter.
- **Nur ein Benutzer** je Rechner kann die Oberfläche nutzen.
- **Benachrichtigungen** gibt es nur, solange die Oberfläche läuft. Windows zeigt Hinweise im Infobereich nicht an, wenn Benachrichtigungen ausgeschaltet sind oder „Nicht stören“ aktiv ist. Warnungen der Stufe Mittel stehen dann nur in der Oberfläche. Sie weist auf ausgeschaltete Benachrichtigungen hin (`ToastEnabled = 0` des Benutzers), nicht aber auf „Nicht stören“ oder andere Einstellungen, die Hinweise unterdrücken. Das Popup ab Hoch hängt davon nicht ab. Als Absender zeigt Windows „OpenSentinel.UI“ mit einem Standardsymbol.
- **Verzögerung:** Die Oberfläche fragt alle 3 Sekunden ab. Das kommt zur Verzögerung von ETW hinzu.
- **Nach dem Start des Dienstes** ist die Prozessliste einige Sekunden unvollständig, bis alle laufenden Prozesse erfasst sind.
- **Mengen:** höchstens 1000 Warnungen, 5000 Prozesse, 300 Einträge je Bereich eines Prozesses und 500 Einträge je Abfrage der Zeitleiste. Wird gekürzt, zeigt die Oberfläche das an.
- **Zeitleiste:** Massenzugriffe in Windows- und Programmordnern stehen nur zusammengefasst beim Prozess.
- **Suche in der Zeitleiste** unterscheidet Groß- und Kleinschreibung nur bei Umlauten und anderen Zeichen außerhalb von ASCII.
- **Suche nach Sätzen:** Begründungen und Lücken werden seit Phase 8b als Kennung mit Werten gespeichert. Die Suche der Zeitleiste findet sie in jeder Sprache, aber nur innerhalb des festen Satzes oder eines eingesetzten Wertes, nicht über die Grenze hinweg (gefunden wird „umbenanntes Werkzeug“, nicht „Werkzeug powershell“).
- **Sprache:** Warnungen und Lücken aus der Zeit vor Phase 8b bleiben deutsch. Fehlertexte von Windows und .NET, das Ereignisprotokoll und die Konsolenmeldungen der Befehle werden nicht übersetzt.
- **Eigene Warnung:** Die Oberfläche ist nicht signiert. Das Einschalten des Autostarts kann deshalb selbst als Autostart eines unbekannten Programms bewertet werden.
- **`dotnet`-Telemetrie:** Nach dem Packen von Dokumenten kann sie weiter eine Warnung Mittel auslösen. Eine Ausnahme wurde verworfen, weil sie ausnutzbar wäre ([Decisions.md](Decisions.md#10-ergänzungen-aus-phase-6)). Abhilfe: `DOTNET_CLI_TELEMETRY_OPTOUT=1` setzen.

### Designs (Phase 8b)

- Beim Wechsel des Designs bleiben Seite und Auswahl, aber nicht die Scrollposition und der gewählte Reiter innerhalb einer Seite.
- Der Wechsel zwischen hell, dunkel und hohem Kontrast in Windows ist in der laufenden Anwendung nur mit „Modern“ in der Übersicht geprüft. „Klassisch“ und das Popup sind dafür nur an Bildern mit Beispieldaten geprüft.

### Speicherverwaltung (Phase 7)

- **Archive sind nicht in der Oberfläche durchsuchbar.** Sie zeigt nur die Lücke mit Zeitraum. Lesen lassen sie sich als Administrator, siehe [Installation.md](Installation.md#archive-lesen). Windows PowerShell 5.1 liest ohne Meldung nur den ersten Block einer Datei.
- **Bei anhaltend hoher Last** reicht der Verlauf kürzer zurück als `RetentionDays`. Ist auch das Archiv voll, wird das älteste Archiv gelöscht.
- **Aufbewahrung in Archiven** gilt tageweise: Einträge können bis zu einen Tag länger liegen.
- **Doppelte Einträge:** Nach einem Absturz im falschen Augenblick steht ein Block in Archiv und Datenbank. Eine lange ruhende Verbindung kann archiviert sein und mit ihren Gesamtzahlen erneut erscheinen. Bytes aus beiden Quellen daher nicht einfach addieren.
- **Offene Warnungen ab Hoch** sind nicht unbegrenzt geschützt: Über 5000 oder nach 365 Tagen werden auch sie gelöscht. Startet eine Flut unter ständig wechselnden Programmpfaden, trifft es dann die ältesten.
- **Extreme Last:** Bei rund 6000 angelegten Dateien je Sekunde gingen nach der Verbesserung in Phase 8 in 45 s keine Ereignisse mehr verloren. Eine Zusage ist das nicht: Ein schwächerer Rechner, mehr Last oder Programme mit höherer Priorität können den Puffer weiter füllen. Verluste stehen als Lücke in der Zeitleiste. Der Arbeitsspeicher stieg auf rund 620 MB.
- **Gesenkte Grenze:** Nach dem Neustart mit kleinerem `MaxTotalSizeMB` dauert es bei großen Datenbanken einige Minuten, bis sie eingehalten ist.
- **Umstellung älterer Datenbanken:** Beim ersten Start schreibt der Dienst die Aktivitätstabellen neu. Das braucht vorübergehend etwa noch einmal so viel Platz wie die Datenbank. Gemessen: 227 MB in 3 s, 899 MB in 11 s. Ein Abbruch dabei schadet nicht, der nächste Start wiederholt sie. Von Schema 7 auf 9 stellte der Dienst eine Datenbank mit 524 MB ohne merkliche Verzögerung um.
- **Kurzes Überschreiten** ist bei großen Schreibmengen auf langsamen Rechnern oder Datenträgern möglich, in einem Test in der CI waren es rund 10 %; der nächste Speichervorgang holt es auf. Länger dauern kann es, wenn ein anderes Programm die Datenbank dauerhaft lesend offen hält oder Archive gegen Löschen sperrt. Der Dienst meldet Fehler der Bereinigung mit Ereignis 1310.

### Stabilität (Phase 8)

- **Beschädigte Datenbank:** Der Dienst beginnt eine neue. Frühere Einträge und Warnungen stehen dann nur noch in der beiseitegestellten Datei, die Lernzeit von 24 Stunden beginnt neu. Ein Schaden fällt erst auf, wenn die betroffene Stelle gelesen wird. Beiseitestellen scheitert, solange jemand liest; der Dienst versucht es weiter.
- **Volle Festplatte:** Zurückgehaltene Daten liegen nur im Arbeitsspeicher. Was nicht hineinpasst, wird verworfen und gezählt.
- **Harter Abbruch:** Die ETW-Sitzungen laufen weiter, bis der Dienst oder Windows neu startet. Der nächste Start übernimmt sie und beendet die Sitzungen inzwischen ausgeschalteter Funktionen.
- **Priorität:** Der Dienst läuft eine Stufe über normal. Auf Rechnern mit wenigen Kernen kann das andere Programme unter Volllast spürbar bremsen; gemessen ist nur ein Rechner mit 8 logischen Kernen.
- **Uhrumstellung:** Der Abgleich erfolgt höchstens einmal je Sekunde. Ereignisse, die im Augenblick der Umstellung entstehen, können mit der alten Zeit erscheinen. Geprüft nur mit Unit-Tests, die Uhr des Rechners wurde nicht verstellt.
- **Ruhezustand:** Nach dem Aufwachen läuft die Überwachung weiter. Die Zeit dazwischen erscheint nicht als Lücke, weil in ihr nichts laufen konnte.
- **Langer Lauf:** Geprüft sind zwei Stunden, nicht Tage. Er lag in der Lernzeit von 24 Stunden, in der neue und geänderte Programme noch nicht bewertet werden. Die Zahl der Fehlalarme danach ist nicht gemessen. In Phase 8b meldete der Dienst bei rund 45 Minuten Nutzung durch fremde Programme nur Information, auch nach künstlich beendeter Lernzeit; das ist zu kurz für eine Aussage.

### Installation (Phase 9)

- **Nicht signiert:** SmartScreen und die Abfrage nach Administratorrechten nennen einen unbekannten Herausgeber. Die SHA-256-Prüfsumme zeigt nur, dass die Datei die aus dem Release ist.
- **.NET ist enthalten:** Windows Update aktualisiert es nicht. Sicherheitsupdates kommen erst mit einer neuen Version von OpenSentinel, und die sucht OpenSentinel nicht selbst.
- **Ein Konto:** Nur das bei der Installation angemeldete Konto kann die Daten ansehen. Andere Konten desselben Rechners werden überwacht, sehen aber keine Warnungen.
- **Autostart anderer Konten:** Die Deinstallation entfernt den Autostart nur bei Konten, die gerade angemeldet sind. Ein übrig gebliebener Eintrag zeigt ins Leere. Ebenso löscht sie `ui.json` nur beim eingetragenen Konto.
- **Spuren, die Windows selbst anlegt**, bleiben nach der Deinstallation: etwa Einträge in `HKCU\…\Start\TileProperties`, im Benachrichtigungscenter, im Kompatibilitätsspeicher und im Ereignisprotokoll. OpenSentinel ändert diese Verwaltungsdaten von Windows nicht.
- **Abbruch beim Update:** Ab dem Kopieren lässt sich ein Update nicht mehr abbrechen. Wird der Installer hart beendet, steht die Überwachung, bis er erneut gelaufen ist.

## 3. Projektrisiken

| Risiko | Folge | Gegenmaßnahme |
|---|---|---|
| Zu viele Dateiereignisse | Last, Verluste | eigene Sitzung, Zusammenfassung, Last gemessen (Abschnitt 5) |
| Unvollständige Prozesszuordnung | falsche Verdächtigung | Zuordnungsqualität speichern, bei `unknown` keine hohe Risikostufe |
| Fehlalarme (Backup, Virenscanner, Indexdienst) | Warnungen werden ignoriert | nur Ereignisketten bewerten, Ausnahmen, Testdatensatz |
| Sensible Metadaten in der Datenbank | Datenschutzproblem bei Zugriff durch Dritte | Zugriffsrechte, Schwärzung, kurze Aufbewahrung |
| Dienst mit hohen Rechten | Angriffsziel | kleine Pipe-Schnittstelle, strikte Prüfung, Sicherheitsprüfung in Phase 8 |
| Provider ändern sich je Windows-Version | fehlende Felder | Ereignisversion prüfen, Ausweichweg, Test auf Windows 10 und 11 |
| Npcap für alle Benutzer offen | jedes Programm kann mitschneiden | Hinweis anzeigen, wenn die Beschränkung auf Administratoren aus ist; nie selbst ändern |

## 4. Noch nicht praktisch geprüft

Benötigt Adminrechte und wird **zu Beginn der jeweiligen Phase** getestet, bevor darauf aufgebaut wird:

| Nr. | Prüfung | Phase |
|---|---|---|
| V2 | Startereignis auf Windows 10: Version und `ProcessSequenceNumber` | 2 |
| W2 | Computerdaten in virtuellen Maschinen: Schlüssel von VirtualBox, VMware und Hyper-V-Gast nur nach Dokumentation | 7 |

**Fälschbarkeit:** Normale Benutzer können sich nicht als Quelle der Kernel-Provider für Prozesse, Dateien, Registry und Netzwerk registrieren (geprüft, Zugriff verweigert). Beim **DNS-Client ist es möglich**: Der Ereigniskopf nennt aber den echten Absender. Deshalb zählen nur Ereignisse des Windows-DNS-Dienstes. Geprüft nur unter Windows 11. Software mit Adminrechten kann weiterhin alle Quellen fälschen.

## 5. Praktisch geprüft

Am 2026-12-31 mit einem Prüfprogramm und Adminrechten auf Windows 11 Pro, Build 26200:

| Nr. | Ergebnis |
|---|---|
| V1 | 400 von 400 kurzlebigen Prozessen mit richtiger Kommandozeile. Mit einer zweiten privaten Systemsitzung parallel: 200 von 200 in beiden. Der `NT Kernel Logger` war nicht Teil des Versuchs |
| V2 | Startereignis Version 4 mit Sequenznummern; 400 von 400 Prozessen mit richtigem Start, Ende, Exitcode, Pfad und Elternprozess. Bestand: 262 von 263 laufenden Prozessen |
| V3 | Nach hartem Abbruch laufen Sitzungen weiter und lassen sich unter gleichem Namen übernehmen. Eine von außen beendete Sitzung wird nach 36 ms bemerkt |
| V4 | Prozess-ID stimmt bei direkten Zugriffen. Beim Kopieren und bei verzögertem Schreiben steht dort PID 4; dann zählt der öffnende Prozess. Eingeblendete Dateien erzeugen kein Leseereignis |
| V5 | `FilePath` ist beim Umbenennen der **neue** Name; der alte stammt aus dem Öffnen |
| V6 | Ruhig: rund 1.000 Datei- und 3.000 bis 4.000 Registry-Ereignisse/s. Vier parallele Builds: rund 40.000 Dateiereignisse/s |
| V7 | TCP, UDP und QUIC, ein- und ausgehend: richtige Prozess-ID in den Nutzdaten, nicht im Ereigniskopf. Ports in Netzwerk-Reihenfolge, Bytezahlen bei TCP und UDP exakt. Rund 2.200 Ereignisse/s Grundlast |
| V8 | Die Ereignisse 3018 und 3020 kommen vom DNS-Dienst und nennen den anfragenden Prozess. 3006 und 3008 kommen vom Programm selbst |

**Eigene Last** des Dienstes nach Phase 4 mit eingeschaltetem Paketmitschnitt, ein Lauf auf demselben Rechner, 100 % entsprechen einem Prozessorkern:

| Abschnitt | CPU | Arbeitsspeicher |
|---|---|---|
| Start, 12 s, mit Erstprüfung aller laufenden Programme | 62 % | 130 MB |
| Ruhe, 10 s | 1 % | 126 MB |
| fortlaufende Builds, 20 s | 13 % | 322 MB |

Dabei fielen rund 32.000 Pakete an. In keinem Abschnitt meldete der Dienst eine Lücke oder verlorene Ereignisse. Ein Lauf über zwei Stunden steht unter Phase 8.

Verloren ging bei V1 bis V3 und bei V7 kein Ereignis. Zustellung nach 0,8 s im Median, höchstens 1,3 s.

**Verhaltensanalyse (Phase 5)**, mit Adminrechten auf Windows 11:

| Prüfung | Ergebnis |
|---|---|
| Testkette: 25 Dateien lesen, archivieren, Kindprozess, Übertragung über Loopback, echte ETW-Sitzungen | als mindestens Hoch erkannt |
| Dieselbe Kette mit 3 Dateien | keine Warnung ab Mittel |
| Bewertung eines Prozessbaums mit 5000 Prozessen | rund 0,2 s je Auswertung |
| Dienst unter normaler Nutzung (Builds, Git, Archiv packen, Webabruf, PowerShell, Python), zwei Läufe, beim zweiten die Lernzeit künstlich beendet | kein Hoch, kein Kritisch, keine Lücken, keine eigenen Netzendpunkte. Zwei Warnungen Mittel (45 und 55 Punkte) nach dem Packen von Dokumenten, danach sendete `dotnet` rund 11 KB |

Last im Probelauf (100 % entspricht einem Prozessorkern): Start 77 % über 12 s, Ruhe 1,4 %, Nutzung 8,6 bis 10,6 %; Arbeitsspeicher 145 bis 240 MB. Der Probelauf lief mit dem Stand `bb77739`, vor drei kleinen Korrekturen in `52336a3`.

**Oberfläche und Pipe (Phase 6)**, ohne Adminrechte auf Windows 11. Der Pipe-Server lief dabei im Test unter einem Namen ohne geschütztes Präfix, denn dieses verlangt Adminrechte:

| Prüfung | Ergebnis |
|---|---|
| Pipe unter dem geschützten Präfix anlegen | ohne Adminrechte verweigert |
| Ganzer Dienst mit Adminrechten, Zugriff über die geschützte Pipe (nur CI, Windows Server) | Stand und Prozessliste kommen an |
| Zugriff eines nicht eingetragenen Benutzers | verweigert |
| Zugriff über SMB (Rechnername und 127.0.0.1) | verweigert; ohne `PIPE_REJECT_REMOTE_CLIENTS` kam der Zugriff über den Rechnernamen durch |
| Weitere Instanz der Pipe durch den berechtigten Benutzer | verweigert |
| Oberflächenlogik am echten Pipe-Server und einer echten Datenbank: Stand, Prozesse, Zeitleiste, Bestätigen, Ausfall | bestanden |
| Oberfläche gestartet, ohne Dienst | läuft ohne Adminrechte, meldet die fehlende Verbindung; keine TCP- oder UDP-Endpunkte, 146 MB |
| Zweiter Start; Name durch ein fremdes Programm belegt | zeigt das erste Fenster; startet trotzdem |
| Popup auf dem Bildschirm | im Vordergrund, nimmt den Tastaturfokus nicht |
| Prozessbaum mit einer Kette von 20.000 Prozessen | wird angezeigt, kein Absturz |

**Dienst und Oberfläche zusammen (Phase 6)**, auf Windows 11, Dienst mit Adminrechten in der Konsole, Oberfläche ohne:

| Prüfung | Ergebnis |
|---|---|
| Alle Tests mit Adminrechten | 1111: 1105 bestanden, 0 fehlgeschlagen, 6 übersprungen |
| Verbindung über die geschützte Pipe | im ersten Lauf abgewiesen: Der Dienst musste unter der Identität des Clients eine Bibliothek nachladen und durfte es nicht. Behoben, im zweiten Lauf in Ordnung |
| Übersicht, Warnungen, Prozesse, Zeitleiste | echte Daten, 268 Prozesse |
| Harmlose Testwarnung: 30 Beispieldokumente lesen und packen | angezeigt, bestätigt, nach dem Anstieg von Niedrig auf Mittel wieder offen |
| Hinweis im Infobereich bei der Testwarnung | nicht erschienen. Windows-Benachrichtigungen sind auf dem Entwicklungssystem für das Konto ausgeschaltet (`ToastEnabled = 0`), vermutlich die Ursache |
| Last des Dienstes | höchstens 221 MB, rund 11 Sekunden Rechenzeit in 2 Minuten, davon 8 beim Start; keine Lücken, keine Netzendpunkte |

Beide Läufe dauerten nur rund zwei bis drei Minuten.

**Speicherverwaltung und Computerdaten (Phase 7)**, auf Windows 11, Dienst mit Adminrechten in der Konsole, `MaxTotalSizeMB` 100, Oberfläche und laufende Abfragen gleichzeitig. Last: vier Schreiber mit vielen kleinen Dateien und fortlaufende Builds:

| Lauf | Dateien je Sekunde | Größte Summe | Verlorene Dateiereignisse |
|---|---|---|---|
| 1, vor dem Umbau, 290 s | 6650 | **285 MB, Grenze nicht eingehalten** | je 5 s rund 70.000 bis 140.000 |
| 2, Schema 7, 150 s | 6100 | 102 MB, an 16 von 773 Messpunkten über der Grenze | mehrere Hunderttausend |
| 3, endgültiger Stand `72fa6f2`, 100 s | 7400 | **93,3 MB** | 3956 |

| Prüfung | Ergebnis |
|---|---|
| Harter Abbruch, danach Prüfung (Läufe 1 bis 3) und Neustart (Läufe 1 und 2) | Datenbank unbeschädigt, alle Archive lesbar, offene Warnung Hoch erhalten |
| Kennwort in Kommandozeilen | weder in der Datenbank noch in Archiven im Klartext |
| Popup bei einer echten Warnung Hoch | in allen drei Läufen sichtbar |
| Antwortzeiten der Pipe unter Last (Lauf 3) | im Median 8 bis 27 ms, höchstens 962 ms |
| Programm liest Prozessor, Hardware, Arbeitsspeicher, Benutzerkonten und Netzwerk über Registry und WMI und schreibt eine Datei (Lauf 2) | Warnung Mittel, 50 Punkte, mit richtigem Programm und Fundstellen |
| WMI-Sitzung im Test: Prozess-ID und Startzeit | stimmen |
| Netzendpunkte des Dienstes | keine |

**Stabilität (Phase 8)**, auf Windows 11 mit 8 logischen Kernen, Dienst mit Adminrechten in der Konsole.

Dieselbe Last mit altem und neuem Stand, 45 s, `MaxTotalSizeMB` 100:

| Stand | Dateien je Sekunde | Höchster Pufferstand (von 300.000) | Verlorene Dateiereignisse | Arbeitsspeicher | Größte Summe |
|---|---|---|---|---|---|
| vor Phase 8 (`867e535`) | 6226 | 300.000 | 76.197 | 791 MB | 66,0 MB |
| `2623634` | 6092 | 89.659 | 0 | 625 MB | 86,9 MB |

Zwei Stunden normale Nutzung mit Oberfläche, Stand `2623634`, 100 % entsprechen einem Prozessorkern:

| Messwert | Dienst | Oberfläche |
|---|---|---|
| CPU im Mittel (höchster Minutenwert) | 1,0 % (7,5 %) | 0,4 % (7,0 %) |
| Arbeitsspeicher im Mittel (höchster Wert) | 249 MB (381 MB) | 224 MB (244 MB) |
| Privater Speicher, erste und letzte halbe Stunde | 213 und 193 MB | 147 und 165 MB |
| Handles | 604 bis 631 | 594 bis 720 |
| Netzereignisse, von 9.267.407 aller Programme | 0 | 0 |
| TCP- und UDP-Endpunkte in 115 Abfragen | 0 | 0 |

| Prüfung | Ergebnis |
|---|---|
| Gegenprobe der Netzmessung: eigene Verbindung des Messprogramms | erkannt |
| Datenordner im langen Lauf | von 3,5 auf 70,4 MB, Datenbank unbeschädigt |
| Warnungen und Verlustlücken im langen Lauf | keine |
| Ruhezustand von knapp fünf Minuten | alle sieben Sitzungen liefen weiter, Ereignisse kamen an |
| Computerdaten: Arten je Prozess innerhalb von zwei Minuten (196 Prozesse) | eine Art 157, zwei 23, drei 9, vier 3, fünf 4 |
| Harter Abbruch und Neustart | verwaiste Sitzungen übernommen, Datenbank unbeschädigt |
| Jede der sieben Sitzungen von außen beendet | nach 1,1 s wieder da, je eine Lücke vermerkt |
| Beschädigte Datenbank beim Start | nach 0,3 s ersetzt, Lücke vermerkt |
| Festplatte im Betrieb voll (virtuelles Laufwerk, 300 MB) | Dienst läuft weiter; nach dem Freigeben gespeichert, Datenbank unbeschädigt |
| Zweiter Dienst mit demselben Datenordner | wartet, übernimmt nach dem Ende des ersten |
| Start bei ganz voller Festplatte | **nicht geprüft**: Im Versuch reichten die freien 300 KB. Derselbe Ablauf ist nur mit gesperrtem Datenordner belegt |

**Ausbau (Phase 8b)**, auf Windows 11, Dienst mit Adminrechten in der Konsole, Oberfläche ohne. 100 % entsprechen einem Prozessorkern.

| Prüfung | Ergebnis |
|---|---|
| Design und Sprache wechseln, bei offenem Fenster, im Infobereich und mit offenem Popup | ohne Neustart, Seite und Warnung bleiben |
| Windows auf hell, dunkel und hohen Kontrast umstellen („Modern“, Übersicht) | Farben sofort übernommen, lesbar |
| Hinweis von Windows bei einer Testwarnung Mittel (P1) | erschienen, rund 14 s nach dem Programmstart |
| Jede der fünf Meldestufen mit Testwarnungen | 1 nur Kritisch, 2 ab Hoch, 3 ab Mittel, 4 ab Niedrig, 5 auch Information. Popup ab Hoch, auf Stufe 1 nur bei Kritisch |
| Installiertes Testprogramm liest nach einem Update erstmals Computerdaten, auch wenn nur die Bibliothek ausgetauscht ist (Lernstand künstlich um drei Tage vorverlegt) | Mittel, auf der Standardstufe gemeldet |
| Dasselbe bei einem Programm, das die Daten schon vorher las | Information, kein Hinweis |
| Umstellung einer echten Datenbank von Schema 7 auf 9, 524 MB | ohne merkliche Verzögerung, unbeschädigt, alte Warnung erhalten |
| CPU unter hoher Dateilast, vor und nach Phase 8b | beide rund 31 %; mit gleichzeitigem Archivieren rund 45 % |
| Größengrenze 1024 MB unter Last | höchstens 1003 MB, keine Verlustlücken |
| Export aller Daten samt Archiv | 30 s über den Befehl, 54 s über die Oberfläche, 26 MB |
| Export eines Programms | 26 bis 28 s, enthält nur dieses Programm, auch aus dem Archiv |
| Export mit Strg+C abgebrochen (dreimal), UAC-Abfrage abgelehnt | keine Datei bleibt zurück, die Oberfläche meldet den Abbruch |
| Netzendpunkte des Dienstes in allen Messungen | 0 |

**Paketmitschnitt (Phase 8b)**, mehrere Adapter:

| Prüfung | Ergebnis |
|---|---|
| Zehn Minuten Mitschnitt, davon rund sechs mit Last aus dem Internet, 725 MB; danach drosselte die Gegenstelle | rund 4 % CPU, Arbeitsspeicher höchstens 296 MB und gleichbleibend, keine verlorenen Pakete |
| Eine Minute Last aus dem lokalen Netz, 4 MB/s | rund 4 % CPU, keine verlorenen Pakete; über 2000 je Sekunde zählen wie vorgesehen nur in den Flüssen |
| „Ethernet“ aus- und wieder eingeschaltet | je eine Lücke von 1 bis 2 s, danach wieder Pakete |
| Ruhezustand, knapp vier Minuten | Mitschnitt und Überwachung liefen von selbst weiter |
| Mitschnitt an der Größengrenze, 1024 MB, vor der Korrektur | **kein Paket blieb gespeichert**, rund 1,3 Millionen Einträge in elf Minuten sofort gelöscht |
| Dasselbe nach der Korrektur, Grenze 100 MB, 75 s Datei- und Netzlast zugleich | 50.091 Pakete und alle Flüsse bleiben (rund 10 %), Summe höchstens 90,8 MB; rund 51 % CPU, 621 MB Arbeitsspeicher |
| Rechner ohne Npcap | in der CI (Windows Server) startet und endet der Dienst mit eingeschaltetem Mitschnitt sauber; längerer Betrieb mit Oberfläche **nicht geprüft** |

**Installer (Phase 9)**, in der Windows Sandbox mit Windows 11, Build 26100, ohne vorhandenes OpenSentinel und ohne Npcap. `scripts/Test-Installer.ps1` lief mit 63 Prüfungen ohne Fehler:

| Prüfung | Ergebnis |
|---|---|
| Neuinstallation | 7 s; Dienst läuft automatisch als LocalSystem, alle sieben Sitzungen aktiv, Zugang und Autostart für das angemeldete Konto |
| Programmordner | keine Datei und kein Ordner für normale Benutzer änderbar; ein anderer Ort wird abgelehnt |
| Dienst hart beendet | Windows startet ihn neu, Sitzungen übernommen |
| Update bei laufender Oberfläche | 9 s; Einstellungen Zeichen für Zeichen gleich, Datenbank erhalten, ausgeschalteter Autostart bleibt aus, keine alten Dateien |
| Ältere Version | abgelehnt, Dienst läuft weiter |
| Installer beim Kopieren hart beendet und Dienst gelöscht, danach Reparatur | vollständig wiederhergestellt, Daten erhalten |
| Deinstallation mit behaltenen Daten, mit verwaisten Sitzungen und laufender Oberfläche | nur Einstellungen und Daten bleiben, eine neue Installation übernimmt sie |
| Deinstallation mit Daten | keine Dateien, kein Dienst, keine Sitzungen, keine eigenen Einträge in der Registry |
| Ein anderes Administratorkonto führt den Installer aus | Zugang und Autostart erhält das angemeldete Konto, nicht das des Installers |
| Neustart von Windows | Dienst läuft 7 s nach dem Systemstart, alle Sitzungen aktiv, Oberfläche im Infobereich; Deinstallation danach ohne Reste |
| Netzendpunkte des Dienstes | 0 |

Danach auf dem Entwicklungssystem (Windows 11 Pro, mit Npcap) über den Assistenten und mit echten UAC-Abfragen:

| Prüfung | Ergebnis |
|---|---|
| Oberfläche nach der Installation | läuft ohne Adminrechte; Programm- und Datenordner sind für das Konto gesperrt |
| Hinweise von Windows bei zwei Testwarnungen Mittel | unter „OpenSentinel“ verbucht |
| Export: UAC-Abfrage abgelehnt | keine Datei; „Export abgebrochen“ verschwindet nach 10,0 s |
| Export bestätigt | 4,5 s einschließlich der Abfrage, Datei vollständig lesbar |
| Paketmitschnitt an der Grenze von 100 MB, 70 s Dateilast und 1.500 DNS-Fragen je Sekunde mit 247 Zeichen langen Namen | 23.503 Pakete bleiben, Anteil samt Namen rund 10,1 MB; Summe höchstens 86,8 MB, Datenbank unbeschädigt |
| Deinstallation mit Daten | Dateien, Dienste, Autostart und Startmenü wie vor der Installation; nur acht Registry-Einträge, die Windows selbst angelegt hatte, blieben und wurden von Hand entfernt |
