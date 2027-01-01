using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Core.Processes;

public enum SignatureStatus
{
    NotChecked,
    Valid,
    NotSigned,
    Invalid,
    Error,
}

public sealed record SignatureResult(SignatureStatus Status, string? Signer, LocalText? Note);

/// <summary>
/// Hash und Signaturstand einer Programmdatei. <see cref="FileInspection.ImageConfirmed"/> ist wahr, wenn der
/// Prozess vor und nach der Prüfung noch lief und Windows für ihn denselben Pfad nannte.
/// <see cref="FileInspection.OriginalName"/> ist der in der Versionsressource eingetragene Dateiname; er wird
/// nicht gespeichert.
/// </summary>
public sealed record FileInspection(
    string? Sha256, SignatureStatus SignatureStatus, string? Signer, LocalText? Note, bool ImageConfirmed = false,
    string? OriginalName = null);

public interface ISignatureVerifier
{
    /// <summary>Prüft die Signatur über das bereits geöffnete Handle. Darf keine Netzwerkverbindung auslösen.</summary>
    SignatureResult Verify(string path, SafeFileHandle handle);
}
