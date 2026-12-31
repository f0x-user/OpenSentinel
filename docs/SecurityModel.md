# Sicherheitsmodell

Stand: Phase 3. Die Spalte „Status“ zeigt, was bereits umgesetzt ist. Bedrohungen stehen in [ThreatModel.md](ThreatModel.md).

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
| Eigener Code bindet keine `System.Net`-Bibliotheken ein | umgesetzt, durch Test gesichert |
| Pakete mit bekannten Schwachstellen brechen den Build ab | umgesetzt |
| CI mit Leserechten und auf Commits festgelegten Actions | umgesetzt |
| Datenordner nur für SYSTEM und Administratoren | umgesetzt |
| Schwärzung bekannter Geheimnisse in Kommandozeilen | umgesetzt |
| Registry-Wertdaten und Paketinhalte nicht speichern | Registry umgesetzt, Paketinhalte Phase 4 |
| Pipe nur lokal, Zugriff über Benutzer-SID, Prüfung der Gegenstelle | Phase 6 |
| Protokoll sicherheitsrelevanter Konfigurationsänderungen | Phase 6 |
| Netzwerkfreiheit zur Laufzeit nachgewiesen | Phase 8 |
| Installation in einen vor Benutzern geschützten Ordner | Phase 9 |

## Was OpenSentinel nie tut

Eingaben, Bildschirm, Ton oder Zwischenablage aufzeichnen, TLS aufbrechen, Prozesse beenden oder manipulieren, Firewallregeln ändern, sich verstecken oder sich ohne Zustimmung aktualisieren.
