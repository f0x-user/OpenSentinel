# OpenSentinel.Registry

Registry-Ereignisse mit Prozesszuordnung.

**Stand:** Phase 3 implementiert. `RegistryActivityCorrelator` löst Schlüsselblöcke zu Pfaden auf und ordnet Zugriffe Prozessen zu, `RegistryClassifier` vergibt Kategorien (z. B. Autostart, Firewall, Defender), `RegistryAccessRecord` ist der Datensatz. Wertdaten werden nicht erfasst.
