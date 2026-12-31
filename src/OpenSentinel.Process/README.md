# OpenSentinel.Process

Prozessverfolgung (`ProcessTracker`), Gerätepfade (`DevicePathResolver`), Schwärzung der Kommandozeile (`CommandLineRedactor`), Dateiprüfung mit SHA-256 (`FileInspector`), Signaturprüfung (`WinTrustSignatureVerifier`) und Versionsressource (`VersionResource`).

**Stand:** Phase 5. Bei Hash und Signatur ist vermerkt, ob die geprüfte Datei nachweislich die des laufenden Prozesses ist (`RunningImage`); sonst gelten sie als nicht bestätigt. Die Versionsressource liefert den ursprünglichen Dateinamen (`OriginalName`), mit dem umbenannte Werkzeuge erkannt werden. Die Signaturprüfung erfolgt offline ohne Sperrprüfung. Netzwerkpfade werden nie geöffnet.
