# OpenSentinel.Analysis

Verhaltensanalyse: fasst Beobachtungen zu Vorgängen zusammen, bewertet sie mit Merkmalen, Ketten und Risikostufen und führt die Warnungen fort.

**Stand:** Phase 5. Wichtige Klassen: `BehaviorAnalyzer` (Eingang und Auswertung), `OperationBuilder` (Vorgänge über Prozessbaum und Archivübergabe), `IndicatorRules` mit `ExecutionRules`, `DataRules`, `SystemDataRules` (mit `SystemDataClassifier`), `NetworkRules`, `ObservationRules` und `CommandPatterns` (Merkmale), `RiskAssessment` (Punkte, Ketten, Stufen), `AlertLedger` (Fortschreibung, Herabstufung, Wiederholungen), `AlertBuilder` und `AlertText` (Warnung und Klartext), `Baseline` (Lernstand), `ProgramClassifier` (Einordnung der Programme). `NetworkScope` unterscheidet Internetadressen selbst; die Bibliothek bindet kein `System.Net` ein.
