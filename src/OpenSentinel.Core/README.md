# OpenSentinel.Core

Gemeinsame Grundlagen ohne Abhängigkeit zu anderen OpenSentinel-Projekten: Konfiguration, Prozessmodell (Prozessidentität, Prüfergebnisse, Überwachungslücken), Ereignismodell, Netzwerkmodell und Warnungsmodell.

**Stand:** Phase 5. Konfigurationsmodell mit Prüfung (einschließlich `AnalysisOptions`), Prozessmodell (`ProcessInfo`, `FileInspection`, `SignatureResult`), Datei-, Registry- und Lückenmodell (`FileActivity`, `RegistryActivity`, `MonitoringGap`), Netzwerkmodell (`NetworkConnection`, `DnsQuery`, `PacketRecord`, `PacketFlow`, `PacketCaptureOptions`), Modul-Ereignis (`ModuleLoad`) sowie Warnungsmodell (`Alert`, `AlertStep`, `RiskLevel`, `Confidence`, `IndicatorKind`, `BaselineEntry`).
