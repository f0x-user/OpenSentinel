# OpenSentinel.ETW

Startet, beendet und überwacht die ETW-Sitzungen und zählt verlorene Ereignisse.

**Stand:** Phase 5. Sechs dauerhafte Sitzungen: `OpenSentinel-Core`, `OpenSentinel-System` (Prozesse), `OpenSentinel-Volume` (Dateien), `OpenSentinel-Registry`, `OpenSentinel-Network` (Verbindungen und DNS) und `OpenSentinel-Modules` (geladene Bibliotheken; nur bei eingeschalteter Analyse). `OpenSentinel-Inventory` läuft nur kurz beim Start für den Bestand offener Dateien und Schlüssel. Wichtige Klassen: `ProcessTraceSession`, `FileTraceSession`, `RegistryTraceSession`, `NetworkTraceSession`, `ModuleTraceSession`, `KernelFileEventReader`, `KernelRegistryEventReader`, `KernelNetworkEventReader`, `KernelImageEventReader`, `DnsClientEventReader`, `InventoryTrace`. Die Tests mit echten ETW-Sitzungen brauchen Administratorrechte.
