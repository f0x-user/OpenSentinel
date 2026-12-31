# Sicherheitsmodell

Stand: Phase 5. Die Spalte „Status“ zeigt, was bereits umgesetzt ist. Bedrohungen stehen in [ThreatModel.md](ThreatModel.md).

## Rechte

| Teil | Konto | Aufgabe |
|---|---|---|
| Dienst | LocalSystem | Ereignisse sammeln, auswerten, speichern |
| Oberfläche | angemeldeter Benutzer, nicht erhöht | anzeigen, Warnungen bestätigen, Einstellungen anfragen |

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
| Protokoll der Analyse ohne Pfade, Ziele und Programmnamen; Steuerzeichen in Warnungstexten ersetzt | umgesetzt |
| Ausnahmen per Prüfsumme nur mit vollständigem SHA-256 | umgesetzt |
| Warnungsspeicher mit festen Obergrenzen und Aufbewahrung | umgesetzt |
| Lesen über `alerts` ändert keine Daten | umgesetzt |
| Pipe nur lokal, Zugriff über Benutzer-SID, Prüfung der Gegenstelle | Phase 6 |
| Protokoll sicherheitsrelevanter Konfigurationsänderungen | Phase 6 |
| Netzwerkfreiheit zur Laufzeit nachgewiesen | Phase 8 |
| Installation in einen vor Benutzern geschützten Ordner | Phase 9 |

## Was OpenSentinel nie tut

Eingaben, Bildschirm, Ton oder Zwischenablage aufzeichnen, TLS aufbrechen, Prozesse beenden oder manipulieren, Firewallregeln ändern, sich verstecken oder sich ohne Zustimmung aktualisieren.
