# OpenSentinel.Analysis

Behavior analysis: groups observations into operations, rates them with indicators, chains and risk levels, and maintains the alerts.

Key classes: `BehaviorAnalyzer` (input and evaluation), `OperationBuilder` (operations via process tree and archive handover), `IndicatorRules` with `ExecutionRules`, `DataRules`, `SystemDataRules` (with `SystemDataClassifier`), `NetworkRules`, `ObservationRules` and `CommandPatterns` (indicators), `RiskAssessment` (points, chains, levels), `AlertLedger` (updates, downgrades, repeats), `AlertBuilder` and `AlertText` (alert and plain text), `Baseline` (baseline), `ProgramClassifier` (classification of programs). `NetworkScope` distinguishes internet addresses itself; the library does not link `System.Net`.
