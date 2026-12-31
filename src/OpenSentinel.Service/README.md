# OpenSentinel.Service

Windows-Dienst, der alle Überwachungskomponenten zusammenführt. Lässt sich auch in der Konsole starten.

**Stand:** Phase 4. Host mit Konfiguration, Protokollierung und Rechteprüfung. Überwacht Prozesse (`ProcessMonitor`, `ProcessRecorder`), Dateien (`FileMonitor`), Registry (`RegistryMonitor`), Verbindungen und DNS (`NetworkMonitor`) sowie den optionalen Paketmitschnitt (`PacketMonitor`); beendete Sitzungen startet `ActivityMonitor` neu und meldet Lücken je Quelle. Ohne Administratorrechte überwacht er nichts und legt keine Daten an. Fehlt Npcap, warnt er nur, und der Rest läuft weiter; er warnt, wenn Npcap nicht auf Administratoren beschränkt ist, und ändert das nie. Exit-Code 1 bei ungültiger Konfiguration.
