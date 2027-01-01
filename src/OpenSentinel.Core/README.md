# OpenSentinel.Core

Shared foundations with no dependency on other OpenSentinel projects: configuration, process model (process identity, check results, monitoring gaps), event model, network model and alert model.

Configuration model with validation (including `AnalysisOptions`), process model (`ProcessInfo`, `FileInspection`, `SignatureResult`), file, registry and gap model (`FileActivity`, `RegistryActivity`, `MonitoringGap`), network model (`NetworkConnection`, `DnsQuery`, `PacketRecord`, `PacketFlow`, `PacketCaptureOptions`), module event (`ModuleLoad`), WMI access (`WmiAccess`) and alert model (`Alert`, `AlertStep`, `RiskLevel`, `Confidence`, `IndicatorKind`, `BaselineEntry`). `Messages` contains the requests, responses and format of the pipe. `Text/DisplayText` cleans foreign texts before display.
