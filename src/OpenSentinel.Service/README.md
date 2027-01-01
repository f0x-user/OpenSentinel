# OpenSentinel.Service

Windows-Dienst, der alle Überwachungskomponenten zusammenführt. Lässt sich auch in der Konsole starten.

**Stand:** Phase 9. Host mit Konfiguration, Protokollierung und Rechteprüfung. Überwacht Prozesse (`ProcessMonitor`, `ProcessRecorder`), Dateien (`FileMonitor`), Registry (`RegistryMonitor`), Verbindungen und DNS (`NetworkMonitor`), den optionalen Paketmitschnitt (`PacketMonitor`), geladene Bibliotheken (`ModuleMonitor`) und WMI-Abfragen nach Computerdaten (`WmiMonitor`). Beendete Sitzungen startet `ActivityMonitor` neu und meldet Lücken je Quelle. Die Verhaltensanalyse läuft in `AnalysisPipeline` hinter einer Fehlergrenze; Warnungen gehen ins Ereignisprotokoll. Der Befehl `alerts` (`AlertCommand`) gibt gespeicherte Warnungen aus, ohne Dienst oder Überwachung zu starten. Ohne Administratorrechte überwacht der Dienst nichts und legt keine Daten an. Fehlt Npcap, warnt er nur, und der Rest läuft weiter; er warnt, wenn Npcap nicht auf Administratoren beschränkt ist, und ändert das nie. `PipeServer` und `RequestHandler` beantworten Anfragen der Oberfläche, nur für das Konto aus `OpenSentinel:Interface:AllowedUserSid`; ohne Eintrag gibt es keine Pipe. Der Befehl `export` (`ExportCommand`) schreibt gespeicherte Daten in eine ZIP-Datei.

**Betrieb als Dienst:** Den Befehl `setup` (`SetupCommand`) ruft nur der Installer auf. `configure` trägt das an der Sitzung angemeldete Konto ein (`SessionUser`, `InterfaceUserSetting`), `remove` beendet vor der Deinstallation Oberfläche und ETW-Sitzungen und löscht auf Wunsch die Daten. Scheitert eine Komponente unerwartet, meldet der Dienst einen Fehlercode (`ServiceFailure`), damit Windows ihn neu startet. Er schreibt ins Protokoll „Anwendung“, Quelle „OpenSentinel“.

Exit-Code 1 bei ungültiger Konfiguration.
