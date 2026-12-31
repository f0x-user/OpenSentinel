# OpenSentinel.ETW

Startet, beendet und überwacht die ETW-Sitzungen und zählt verlorene Ereignisse.

**Stand:** Phase 3 implementiert. Fünf Sitzungen: `OpenSentinel-Core`, `OpenSentinel-System` (Prozesse), `OpenSentinel-Volume` (Dateien) und `OpenSentinel-Registry`; `OpenSentinel-Inventory` nur kurz beim Start für den Bestand offener Dateien und Schlüssel. Wichtige Klassen: `ProcessTraceSession`, `FileTraceSession`, `RegistryTraceSession`, `KernelFileEventReader`, `KernelRegistryEventReader`, `InventoryTrace`. Die Tests mit echten ETW-Sitzungen brauchen Administratorrechte.
