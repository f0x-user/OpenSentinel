# OpenSentinel.Process

Process tracking (`ProcessTracker`), device paths (`DevicePathResolver`), redaction of the command line (`CommandLineRedactor`), file inspection with SHA-256 (`FileInspector`), signature check (`WinTrustSignatureVerifier`) and version resource (`VersionResource`).

For hash and signature, it is noted whether the checked file is demonstrably the file of the running process (`RunningImage`). Otherwise, they count as not confirmed. The version resource provides the original file name (`OriginalName`), with which renamed tools are detected. The signature check is performed offline, without a revocation check. Network paths are never opened.
