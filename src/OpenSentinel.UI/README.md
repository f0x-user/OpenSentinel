# OpenSentinel.UI

WPF-Oberfläche mit Tray-Symbol. Läuft mit normalen Benutzerrechten und spricht nur über die Named Pipe mit dem Dienst
(`Connection/SentinelClient`). Sie öffnet keine Datenbank und keine Netzwerkverbindung.

| Ordner | Inhalt |
|---|---|
| `ViewModels` | Übersicht, Warnungen, Prozesse, Zeitleiste, Einstellungen, Popup; ohne Fenster testbar |
| `Designs` | `Classic` und `Modern` mit je eigenen Ansichten und Farben; daneben Auswahl und gemeinsames Fensterverhalten |
| `Shell` | Fenster öffnen und beim Designwechsel ersetzen, Infobereich, Symbole, nur eine Instanz je Sitzung |
| `Settings` | `%LocalAppData%\OpenSentinel\ui.json` und Autostart unter `HKCU\...\Run` |

- Start: `OpenSentinel.UI.exe`, mit `--tray` ausgeblendet. Minimieren und Schließen blenden aus, Beenden nur über das Menü im Infobereich.
- Texte vom Dienst können von fremden Programmen stammen und werden vor der Anzeige bereinigt (`DisplayText.Clean`).
- Die Darstellungstests schreiben Bildschirmfotos mit erfundenen Daten in den Ordner aus `OPENSENTINEL_SCREENSHOTS`.
