using Microsoft.Win32.SafeHandles;

namespace OpenSentinel.Core.Processes;

public enum SignatureStatus
{
    NotChecked,
    Valid,
    NotSigned,
    Invalid,
    Error,
}

public sealed record SignatureResult(SignatureStatus Status, string? Signer, string? Note);

/// <summary>Hash und Signaturstand einer Programmdatei.</summary>
public sealed record FileInspection(string? Sha256, SignatureStatus SignatureStatus, string? Signer, string? Note);

public interface ISignatureVerifier
{
    /// <summary>Prüft die Signatur über das bereits geöffnete Handle. Darf keine Netzwerkverbindung auslösen.</summary>
    SignatureResult Verify(string path, SafeFileHandle handle);
}
