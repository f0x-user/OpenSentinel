# OpenSentinel.ETW

Startet, beendet und überwacht die ETW-Sitzungen und zählt verlorene Ereignisse.

**Stand:** Phase 4 implementiert. Sechs Sitzungen: `OpenSentinel-Core`, `OpenSentinel-System` (Prozesse), `OpenSentinel-Volume` (Dateien), `OpenSentinel-Registry` und `OpenSentinel-Network` (Verbindungen und DNS) laufen dauerhaft; `OpenSentinel-Inventory` nur kurz beim Start für den Bestand offener Dateien und Schlüssel. Wichtige Klassen: `ProcessTraceSession`, `FileTraceSession`, `RegistryTraceSession`, `NetworkTraceSession`, `KernelFileEventReader`, `KernelRegistryEventReader`, `KernelNetworkEventReader`, `DnsClientEventReader`, `InventoryTrace`. Die Tests mit echten ETW-Sitzungen brauchen Administratorrechte.
