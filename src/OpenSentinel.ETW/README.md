# OpenSentinel.ETW

Starts, stops and monitors the ETW sessions and counts lost events.

Seven persistent sessions: `OpenSentinel-Core`, `OpenSentinel-System` (processes), `OpenSentinel-Volume` (files), `OpenSentinel-Registry`, `OpenSentinel-Network` (connections and DNS), `OpenSentinel-Modules` (loaded libraries) and `OpenSentinel-Wmi` (WMI queries, event 11; both only when analysis is enabled). `OpenSentinel-Inventory` runs only briefly at startup, for the inventory of open files and keys. Key classes: `ProcessTraceSession`, `FileTraceSession`, `RegistryTraceSession`, `NetworkTraceSession`, `ModuleTraceSession`, `WmiTraceSession`, `WmiActivityEventReader`, `KernelFileEventReader`, `KernelRegistryEventReader`, `KernelNetworkEventReader`, `KernelImageEventReader`, `DnsClientEventReader`, `InventoryTrace`. The tests with real ETW sessions require administrator rights.
