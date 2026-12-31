# OpenSentinel.Process

Prozessverfolgung (`ProcessTracker`), Gerätepfade (`DevicePathResolver`), Schwärzung der Kommandozeile (`CommandLineRedactor`), Dateiprüfung mit SHA-256 (`FileInspector`) und Signaturprüfung (`WinTrustSignatureVerifier`).

**Stand:** Phase 3. Bei Hash und Signatur ist vermerkt, ob die geprüfte Datei nachweislich die des laufenden Prozesses ist (`RunningImage`); sonst gelten sie als nicht bestätigt. Die Signaturprüfung erfolgt offline ohne Sperrprüfung. Netzwerkpfade werden nie geöffnet.
