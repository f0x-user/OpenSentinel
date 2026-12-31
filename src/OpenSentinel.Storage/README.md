# OpenSentinel.Storage

SQLite, JSONL und Aufbewahrung.

**Stand:** Phase 4. SQLite-Datei `opensentinel.db` (`ProcessStore`, Schema 3) im Datenordner (`DataDirectory`, Standard `%ProgramData%\OpenSentinel`). Schema 3 enthält neben den Aktivitäten je Prozess, Pfad und Minute die Tabellen `connections`, `dns_queries`, `packets` und `packet_flows`. Pakete bleiben höchstens 24 Stunden und 500.000 Zeilen. Vorhandene Datenbanken aus Phase 2 und 3 werden auf Schema 3 umgestellt, neuere Schemata bleiben unverändert. `ReadProcessActivity` liefert Dateien, Registry, Verbindungen und DNS eines Prozesses in einem Zeitraum. Größen- und Zeitgrenze wirksam. JSONL und Ausbau folgen in Phase 7.
