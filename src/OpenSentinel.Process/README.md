# OpenSentinel.Process

Prozessverfolgung (`ProcessTracker`), Gerätepfade (`DevicePathResolver`), Schwärzung der Kommandozeile (`CommandLineRedactor`), Dateiprüfung mit SHA-256 (`FileInspector`) und Signaturprüfung (`WinTrustSignatureVerifier`).

**Stand:** Phase 2 implementiert. Die Signaturprüfung erfolgt offline ohne Sperrprüfung. Netzwerkpfade werden nie geöffnet. Tests mit echten ETW-Sitzungen stehen noch aus.
