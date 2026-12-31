using System.Runtime.InteropServices;
using OpenSentinel.Core.Processes;
using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public sealed class WinTrustSignatureVerifierTests : IDisposable
{
    // Von Microsoft eingebettet signiert und auf jedem Testsystem vorhanden.
    private static readonly string Embedded = Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "coreclr.dll");
    private static readonly string Catalog = Path.Combine(Environment.SystemDirectory, "cmd.exe");

    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Embedded_signature_is_valid_and_names_the_signer()
    {
        var result = Verify(Embedded);

        Assert.Equal(SignatureStatus.Valid, result.Status);
        Assert.False(string.IsNullOrEmpty(result.Signer));
    }

    [Fact]
    public void Catalog_signature_is_valid()
    {
        var result = Verify(Catalog);

        Assert.Equal(SignatureStatus.Valid, result.Status);
        Assert.StartsWith("Microsoft Windows", result.Signer, StringComparison.Ordinal);
    }

    [Fact]
    public void Modified_file_with_embedded_signature_is_invalid() =>
        Assert.Equal(SignatureStatus.Invalid, Verify(ModifiedCopy(Embedded)).Status);

    [Fact]
    public void Modified_catalog_file_is_no_longer_signed() =>
        Assert.Equal(SignatureStatus.NotSigned, Verify(ModifiedCopy(Catalog)).Status);

    [Fact]
    public void Own_unsigned_file_and_empty_file_are_not_signed()
    {
        var empty = _temp.File("leer.exe");
        File.WriteAllBytes(empty, []);

        Assert.Equal(SignatureStatus.NotSigned, Verify(typeof(ProcessKey).Assembly.Location).Status);
        Assert.Equal(SignatureStatus.NotSigned, Verify(empty).Status);
    }

    private static SignatureResult Verify(string path)
    {
        using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return new WinTrustSignatureVerifier().Verify(path, handle);
    }

    private string ModifiedCopy(string source)
    {
        var bytes = File.ReadAllBytes(source);
        bytes[0x3000] ^= 0xFF;
        var path = _temp.File(Path.GetFileName(source));
        File.WriteAllBytes(path, bytes);
        return path;
    }
}
