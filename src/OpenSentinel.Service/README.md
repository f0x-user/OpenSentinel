# OpenSentinel.Service

Windows-Dienst, der alle Überwachungskomponenten zusammenführt. Lässt sich auch in der Konsole starten.

**Stand:** Phase 3. Host mit Konfiguration, Protokollierung und Rechteprüfung. Überwacht Prozesse (`ProcessMonitor`, `ProcessRecorder`), Dateien (`FileMonitor`) und Registry (`RegistryMonitor`); beendete Sitzungen startet `ActivityMonitor` neu und meldet Lücken je Quelle. Ohne Administratorrechte überwacht er nichts und legt keine Daten an. Exit-Code 1 bei ungültiger Konfiguration.
