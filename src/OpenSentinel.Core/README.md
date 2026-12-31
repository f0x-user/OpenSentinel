# OpenSentinel.Core

Gemeinsame Grundlagen ohne Abhängigkeit zu anderen OpenSentinel-Projekten: Konfiguration, Prozessmodell (Prozessidentität, Prüfergebnisse, Überwachungslücken), Ereignismodell, Netzwerkmodell und Warnungsmodell.

**Stand:** Phase 6. Konfigurationsmodell mit Prüfung (einschließlich `AnalysisOptions`), Prozessmodell (`ProcessInfo`, `FileInspection`, `SignatureResult`), Datei-, Registry- und Lückenmodell (`FileActivity`, `RegistryActivity`, `MonitoringGap`), Netzwerkmodell (`NetworkConnection`, `DnsQuery`, `PacketRecord`, `PacketFlow`, `PacketCaptureOptions`), Modul-Ereignis (`ModuleLoad`), WMI-Zugriff (`WmiAccess`) sowie Warnungsmodell (`Alert`, `AlertStep`, `RiskLevel`, `Confidence`, `IndicatorKind`, `BaselineEntry`). `Messages` enthält Anfragen, Antworten und Format der Pipe, `Text/DisplayText` bereinigt fremde Texte vor der Anzeige.
