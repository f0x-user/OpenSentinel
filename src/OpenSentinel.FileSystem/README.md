# OpenSentinel.FileSystem

Dateiereignisse und Auflösung von Dateiobjekten zu Pfaden.

**Stand:** Phase 3 implementiert. `FileActivityCorrelator` ordnet Dateiereignisse Prozessen zu, auch für vorher offene Dateien (`AddInventory`). `FileClassifier` vergibt Kategorien nach Pfad und Dateiname, `FileAccessRecord` ist der Datensatz.
