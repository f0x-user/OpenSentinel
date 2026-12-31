# OpenSentinel.ETW

Startet, beendet und überwacht die ETW-Sitzungen und zählt verlorene Ereignisse.

**Stand:** Phase 5. Sieben dauerhafte Sitzungen: `OpenSentinel-Core`, `OpenSentinel-System` (Prozesse), `OpenSentinel-Volume` (Dateien), `OpenSentinel-Registry`, `OpenSentinel-Network` (Verbindungen und DNS), `OpenSentinel-Modules` (geladene Bibliotheken) und `OpenSentinel-Wmi` (WMI-Abfragen, Ereignis 11; beide nur bei eingeschalteter Analyse). `OpenSentinel-Inventory` läuft nur kurz beim Start für den Bestand offener Dateien und Schlüssel. Wichtige Klassen: `ProcessTraceSession`, `FileTraceSession`, `RegistryTraceSession`, `NetworkTraceSession`, `ModuleTraceSession`, `WmiTraceSession`, `WmiActivityEventReader`, `KernelFileEventReader`, `KernelRegistryEventReader`, `KernelNetworkEventReader`, `KernelImageEventReader`, `DnsClientEventReader`, `InventoryTrace`. Die Tests mit echten ETW-Sitzungen brauchen Administratorrechte.
