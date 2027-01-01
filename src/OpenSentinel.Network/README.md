# OpenSentinel.Network

Connections, DNS and optional packet capture.

Connections (TCP and UDP with byte counts) and DNS queries via ETW (`NetworkTraceSession`, `KernelNetworkEventReader`, `DnsClientEventReader`), attribution to processes and derived host name (`ConnectionCorrelator`). `ServiceIdentity` counts only DNS events of the Windows DNS service. Folder `Capture` with `PacketCapture`: optional capture with Npcap, header data only, DNS questions and TLS server name, ALPN and version, no packet contents. Blocked connections (WFP) are not implemented.
