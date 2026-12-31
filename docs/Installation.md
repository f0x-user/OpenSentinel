# Installation

Einen Installer gibt es erst mit Phase 9. Bis dahin lässt sich OpenSentinel nur aus dem Quellcode starten. **Diese Version überwacht Prozesse, Dateien, Registry, Verbindungen und DNS-Anfragen, bewertet Verhaltensketten und zeigt die Ergebnisse in einer Oberfläche (Phase 6).** Blockierte Verbindungen sind nicht umgesetzt; Details in [Limitations.md](Limitations.md).

## Voraussetzungen

- Windows 10 oder 11, 64 Bit (entwickelt und getestet unter Windows 11)
- .NET SDK 10.0.400 oder neuer (10.0.x)
- Für den optionalen Paketmitschnitt: Npcap, siehe unten

## Starten

```powershell
dotnet build
dotnet run --project src/OpenSentinel.Service
dotnet run --project src/OpenSentinel.UI
```

Ohne Administratorrechte startet der Dienst mit einem Hinweis, überwacht nichts und legt keine Daten an.

Eine Registrierung als Windows-Dienst aus einem normalen Benutzerordner wird **nicht empfohlen**: Der Dienst liefe mit hohen Rechten, während jedes Programm des Benutzers seine Dateien austauschen könnte.

## Oberfläche einrichten

Die Oberfläche läuft mit normalen Rechten. Der Dienst gibt seine Daten nur an ein einziges, eingetragenes Konto weiter.

1. Kennung (SID) des Kontos anzeigen, das die Oberfläche benutzt: `whoami /user`
2. Die Kennung in der `opensentinel.json` **neben der Programmdatei des Dienstes** eintragen:

   ```json
   "Interface": {
     "AllowedUserSid": "S-1-5-21-…"
   }
   ```

3. Den Dienst mit Administratorrechten neu starten.
4. `OpenSentinel.UI.exe` als dieses Konto starten, nicht als Administrator.

Ohne Eintrag legt der Dienst keinen Zugang an, und die Oberfläche meldet „Keine Verbindung zum Dienst“. Gruppen und eingebaute Konten erhalten nie Zugang.

- **Schließen** blendet das Fenster nur aus. **Beenden** geht über das Menü im Infobereich.
- `OpenSentinel.UI.exe --tray` startet ausgeblendet. Der Autostart lässt sich in den Einstellungen einschalten und ist anfangs aus.
- **Hinweise** erscheinen für neue Warnungen ab Mittel; für Mittel lassen sie sich abschalten. Ab Hoch erscheint zusätzlich ein Popup. Die Hinweise erscheinen nur, wenn Benachrichtigungen in Windows eingeschaltet sind (Einstellungen → System → Benachrichtigungen) und „Nicht stören“ aus ist.
- **Als gesehen bestätigen** löscht nichts. Steigt die Stufe später, gilt die Warnung wieder als offen.
- Einstellungen des Dienstes zeigt die Oberfläche nur an.

Dienst und Oberfläche gehören in **getrennte Ordner**. Im selben Ordner fehlt dem Dienst eine Bibliothek, und er startet nicht.

## Konfiguration

Die Datei `opensentinel.json` liegt neben der Programmdatei; Vorlage ist `config/opensentinel.json`. Änderungen gelten nach einem Neustart.

| Schlüssel unter `OpenSentinel:Storage` | Standard | Erlaubt |
|---|---|---|
| `RetentionDays` | 7 | 1–365 |
| `PacketCaptureRetentionHours` | 24 | 1–24 |
| `MaxTotalSizeMB` | 1024 | 100–102400 |
| `MaxLogFileSizeMB` | 50 | 1–1024, höchstens `MaxTotalSizeMB` |

| Schlüssel unter `OpenSentinel:PacketCapture` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | false | true/false |

Die Werte werden geprüft. `RetentionDays`, `PacketCaptureRetentionHours` und `MaxTotalSizeMB` wirken bereits; `MaxLogFileSizeMB` noch nicht. Bei ungültigen Werten, falschen Datentypen oder unbekannten Schlüsseln in diesen Abschnitten nennt der Dienst den Fehler und beendet sich mit Exit-Code 1.

| Schlüssel unter `OpenSentinel:Analysis` | Standard | Erlaubt |
|---|---|---|
| `Enabled` | true | true/false; false schaltet die Verhaltensanalyse und die Modulsitzung aus |
| `AllowedSha256` | `[]` | Liste vollständiger SHA-256-Werte, je Eintrag genau 64 Hexzeichen |

| Schlüssel unter `OpenSentinel:Interface` | Standard | Erlaubt |
|---|---|---|
| `AllowedUserSid` | leer (kein Zugang) | SID genau eines Benutzerkontos |

Mit `AllowedSha256` vertraut der Benutzer einem Programm anhand seiner Prüfsumme. Der Dienst nennt die Anzahl beim Start im Protokoll. Das ist eine bewusste Ausnahme, keine Empfehlung; sie gilt nur für genau diese Datei.

## Optionaler Paketmitschnitt

Der Paketmitschnitt ist standardmäßig aus (`Enabled: false`). Er braucht Npcap, das der Benutzer selbst installiert; Npcap ist nicht Open Source und wird nicht mitgeliefert. Fehlt Npcap, warnt der Dienst, und alles andere läuft weiter.

Der Dienst warnt, wenn Npcap nicht auf Administratoren beschränkt ist. Er ändert diese Einstellung nie.

## Verhaltensanalyse und Befehl `alerts`

Warnungen erscheinen im Ereignisprotokoll des Dienstes, sobald sie mindestens Stufe „Mittel“ erreichen. Die Meldung enthält Stufe, Titel und eine Kennung, aber keine Pfade. Die Details zeigen die Oberfläche und der Befehl `alerts`:

```powershell
OpenSentinel.Service.exe alerts
```

Der Befehl braucht Administratorrechte, weil der Datenordner nur für SYSTEM und Administratoren zugänglich ist. Er gibt alle gespeicherten Warnungen aus, die älteste zuerst. Jede beginnt mit ihrer Kennung, dann folgen Titel, Stufe, Sicherheit der Einschätzung, Programm, Zeitraum, Begründung, Zeitleiste und Einschränkungen. Er startet weder Dienst noch Überwachung und legt keine Datenbank an. Ohne Daten endet er mit Exit-Code 0 und meldet „Keine Daten vorhanden.“. Bei einem Fehler, etwa fehlenden Rechten, endet er mit Exit-Code 1.

Das Lesen legt neben der Datenbank Dateien mit den Endungen `-shm` und `-wal` an, siehe [Limitations.md](Limitations.md#verhaltensanalyse-phase-5).
