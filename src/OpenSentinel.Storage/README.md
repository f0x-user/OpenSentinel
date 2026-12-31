# OpenSentinel.Storage

SQLite, JSONL und Aufbewahrung.

**Stand:** Phase 3. SQLite-Datei `opensentinel.db` (`ProcessStore`, Schema 2 mit Aktivitäten je Prozess, Pfad und Minute) im Datenordner (`DataDirectory`, Standard `%ProgramData%\OpenSentinel`). Vorhandene Datenbanken aus Phase 2 werden auf Schema 2 umgestellt, neuere Schemata bleiben unverändert. Größen- und Zeitgrenze wirksam. JSONL und Ausbau folgen in Phase 7.
