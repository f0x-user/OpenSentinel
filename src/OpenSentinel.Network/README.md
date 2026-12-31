# OpenSentinel.Network

Verbindungen, DNS und optionaler Paketmitschnitt.

**Stand:** Phase 4. Verbindungen (TCP und UDP mit Bytezahlen) und DNS-Anfragen über ETW (`NetworkTraceSession`, `KernelNetworkEventReader`, `DnsClientEventReader`), Zuordnung zu Prozessen und abgeleitetem Hostnamen (`ConnectionCorrelator`). `DnsServiceIdentity` zählt nur DNS-Ereignisse des Windows-DNS-Dienstes. Ordner `Capture` mit `PacketCapture`: optionaler Mitschnitt mit Npcap, nur Kopfdaten, DNS-Fragen sowie TLS-Servername, ALPN und Version, keine Paketinhalte. Blockierte Verbindungen (WFP) sind nicht umgesetzt.
