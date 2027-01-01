using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Processes;

/// <summary>
/// Prüft Authenticode-Signaturen über WinVerifyTrust, eingebettet oder über den Windows-Katalog.
/// Läuft vollständig offline: keine Sperrlisten, keine nachgeladenen Zertifikate. Widerrufene
/// Zertifikate werden deshalb nicht erkannt.
/// </summary>
public sealed unsafe partial class WinTrustSignatureVerifier : ISignatureVerifier
{
    private const int TrustNoSignature = unchecked((int)0x800B0100);
    private const int TrustSubjectFormUnknown = unchecked((int)0x800B0003);
    private const int TrustProviderUnknown = unchecked((int)0x800B0001);

    private const uint UiNone = 2;
    private const uint RevokeNone = 0;
    private const uint ChoiceFile = 1;
    private const uint ChoiceCatalog = 2;
    private const uint StateVerify = 1;
    private const uint StateClose = 2;
    private const uint RevocationCheckNone = 0x10;
    private const uint CacheOnlyUrlRetrieval = 0x1000;

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public SignatureResult Verify(string path, SafeFileHandle handle)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(handle);

        var embedded = VerifyEmbedded(path, handle);
        // Viele Windows-Programme tragen keine eigene Signatur, sondern stehen in einem signierten Katalog.
        return embedded.Status == SignatureStatus.NotSigned ? VerifyCatalog(path, handle) ?? embedded : embedded;
    }

    private static SignatureResult VerifyEmbedded(string path, SafeFileHandle handle)
    {
        fixed (char* pathPointer = path)
        {
            var file = new FileInfoData { Size = (uint)sizeof(FileInfoData), Path = pathPointer, File = handle.DangerousGetHandle() };
            return Run(ChoiceFile, &file);
        }
    }

    private static SignatureResult? VerifyCatalog(string path, SafeFileHandle handle)
    {
        // Neue Kataloge nutzen SHA-256, ältere SHA-1.
        foreach (var algorithm in (string[])["SHA256", "SHA1"])
        {
            if (!CryptCATAdminAcquireContext2(out var admin, 0, algorithm, 0, 0))
            {
                continue;
            }

            try
            {
                if (VerifyCatalog(admin, path, handle) is { } result)
                {
                    return result;
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }

        return null;
    }

    private static SignatureResult? VerifyCatalog(nint admin, string path, SafeFileHandle handle)
    {
        Span<byte> hash = stackalloc byte[64];
        var length = (uint)hash.Length;
        fixed (byte* hashPointer = hash)
        {
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle.DangerousGetHandle(), ref length, hashPointer, 0))
            {
                return null;
            }

            var catalog = CryptCATAdminEnumCatalogFromHash(admin, hashPointer, length, 0, 0);
            if (catalog == 0)
            {
                return null;
            }

            try
            {
                var info = new CatalogName { Size = (uint)sizeof(CatalogName) };
                if (!CryptCATCatalogInfoFromContext(catalog, &info, 0))
                {
                    return null;
                }

                fixed (char* pathPointer = path)
                fixed (char* tagPointer = Convert.ToHexString(hash[..(int)length]))
                {
                    var data = new CatalogInfoData
                    {
                        Size = (uint)sizeof(CatalogInfoData),
                        CatalogPath = info.Path,
                        MemberTag = tagPointer,
                        MemberPath = pathPointer,
                        MemberFile = handle.DangerousGetHandle(),
                        Hash = hashPointer,
                        HashLength = length,
                        Admin = admin,
                    };
                    return Run(ChoiceCatalog, &data);
                }
            }
            finally
            {
                CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            }
        }
    }

    private static SignatureResult Run(uint choice, void* subject)
    {
        var data = new TrustData
        {
            Size = (uint)sizeof(TrustData),
            Ui = UiNone,
            Revocation = RevokeNone,
            Choice = choice,
            Subject = subject,
            StateAction = StateVerify,
            Flags = RevocationCheckNone | CacheOnlyUrlRetrieval,
        };
        var action = GenericVerifyV2;
        // INVALID_HANDLE_VALUE: keine Rückfragen an den Benutzer.
        var error = WinVerifyTrust(-1, &action, &data);
        try
        {
            return error switch
            {
                0 => new(SignatureStatus.Valid, GetSigner(data.State), null),
                TrustNoSignature or TrustSubjectFormUnknown or TrustProviderUnknown => new(SignatureStatus.NotSigned, null, null),
                _ => new(SignatureStatus.Invalid, GetSigner(data.State), LocalText.Literal($"0x{error:X8}")),
            };
        }
        finally
        {
            data.StateAction = StateClose;
            _ = WinVerifyTrust(-1, &action, &data);
        }
    }

    private static string? GetSigner(nint state)
    {
        var provider = state == 0 ? 0 : WTHelperProvDataFromStateData(state);
        var signer = provider == 0 ? 0 : WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        var certificate = signer == 0 ? null : WTHelperGetProvCertFromChain(signer, 0);
        if (certificate == null || certificate->Context == 0)
        {
            return null;
        }

        // Der Konstruktor dupliziert den Zertifikatskontext, der Originalkontext bleibt bei WinTrust.
        using var x509 = new X509Certificate2(certificate->Context);
        var name = x509.GetNameInfo(X509NameType.SimpleName, false);
        return name.Length == 0 ? null : name;
    }

    // Aufbau nach wintrust.h und mscat.h; nur 64 Bit.
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public nint PolicyCallback;
        public nint SipClient;
        public uint Ui;
        public uint Revocation;
        public uint Choice;
        public void* Subject;
        public uint StateAction;
        public nint State;
        public nint UrlReference;
        public uint Flags;
        public uint UiContext;
        public nint SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoData
    {
        public uint Size;
        public char* Path;
        public nint File;
        public nint KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CatalogInfoData
    {
        public uint Size;
        public uint Version;
        public char* CatalogPath;
        public char* MemberTag;
        public char* MemberPath;
        public nint MemberFile;
        public byte* Hash;
        public uint HashLength;
        public nint CatalogContext;
        public nint Admin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CatalogName
    {
        public uint Size;
        public fixed char Path[260];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificate
    {
        public uint Size;
        public nint Context;
    }

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WinVerifyTrust(nint window, Guid* action, TrustData* data);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint WTHelperProvDataFromStateData(nint state);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint WTHelperGetProvSignerFromChain(nint provider, uint signer, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ProviderCertificate* WTHelperGetProvCertFromChain(nint signer, uint index);

    [LibraryImport("wintrust.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string hashAlgorithm, nint policy, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint length, byte* hash, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte* hash, uint length, uint flags, nint previous);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATCatalogInfoFromContext(nint catalog, CatalogName* info, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, uint flags);
}
