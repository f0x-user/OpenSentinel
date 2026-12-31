# OpenSentinel.Service

Windows-Dienst, der alle Überwachungskomponenten zusammenführt. Lässt sich auch in der Konsole starten.

**Stand:** Host mit Konfiguration, Protokollierung und Rechteprüfung. Überwacht Prozesse (`ProcessMonitor`, `ProcessRecorder`). Ohne Administratorrechte überwacht er nichts und legt keine Daten an. Exit-Code 1 bei ungültiger Konfiguration.
