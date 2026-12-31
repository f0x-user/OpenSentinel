using System.Diagnostics;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;
using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public sealed class FileInspectorTests : IDisposable
{
    private const string AbcHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private readonly TempDirectory _temp = new();
    private readonly Verifier _verifier = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public async Task Hash_and_signature_are_determined_in_the_background()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier);
        var key = new ProcessKey(1, DateTime.UnixEpoch);

        Assert.True(inspector.TryEnqueue(key, path));
        var result = await inspector.Results.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal((key, new FileInspection(AbcHash, SignatureStatus.Valid, "Test", null)), result);
    }

    [Fact]
    public async Task Result_is_cached_until_the_file_changes()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier);

        inspector.Inspect(path);
        inspector.Inspect(path);
        Assert.Equal(1, _verifier.Calls);

        File.WriteAllText(path, "geändert");
        Assert.NotEqual(AbcHash, inspector.Inspect(path).Sha256);
        Assert.Equal(2, _verifier.Calls);
    }

    [Fact]
    public async Task Replaced_file_with_same_size_and_restored_time_is_checked_again()
    {
        var path = Write("a.exe", "abc");
        var modified = File.GetLastWriteTimeUtc(path);
        await using var inspector = new FileInspector(_verifier);
        inspector.Inspect(path);

        File.WriteAllText(path, "xyz");
        File.SetLastWriteTimeUtc(path, modified);

        Assert.NotEqual(AbcHash, inspector.Inspect(path).Sha256);
        Assert.Equal(2, _verifier.Calls);
    }

    [Fact]
    public async Task File_changed_during_the_check_is_an_error_and_not_cached()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier);
        _verifier.OnVerify = () => File.WriteAllText(path, "xyz");

        Assert.Equal(SignatureStatus.Error, inspector.Inspect(path).SignatureStatus);

        _verifier.OnVerify = null;
        File.WriteAllText(path, "abc");
        Assert.Equal(SignatureStatus.Valid, inspector.Inspect(path).SignatureStatus);
        Assert.Equal(2, _verifier.Calls);
    }

    [Fact]
    public async Task Without_verifier_the_signature_is_not_checked()
    {
        await using var inspector = new FileInspector();

        var result = inspector.Inspect(Write("a.exe", "abc"));

        Assert.Equal(AbcHash, result.Sha256);
        Assert.Equal(SignatureStatus.NotChecked, result.SignatureStatus);
    }

    [Theory]
    [InlineData(@"\Device\Mup\server\share\a.exe")]
    [InlineData(@"\\server\share\a.exe")]
    [InlineData(@"Z:\a.exe")]
    [InlineData("System")]
    public async Task Network_path_is_never_opened(string path)
    {
        var opened = false;
        SafeFileHandle Open(string file)
        {
            opened = true;
            throw new IOException();
        }

        await using var inspector = new FileInspector(_verifier, Open, _ => DriveType.Network);

        Assert.Equal(SignatureStatus.NotChecked, inspector.Inspect(path).SignatureStatus);
        Assert.False(opened);
    }

    [Fact]
    public async Task Link_in_the_path_is_not_followed()
    {
        Directory.CreateDirectory(_temp.File("ziel"));
        File.WriteAllText(Path.Combine(_temp.File("ziel"), "a.exe"), "abc");
        // Eine Verzeichnisverbindung braucht keine Administratorrechte.
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", _temp.File("link"), _temp.File("ziel")])
        {
            RedirectStandardOutput = true,
        })!;
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, process.ExitCode);
        await using var inspector = new FileInspector(_verifier);

        var result = inspector.Inspect(Path.Combine(_temp.File("link"), "a.exe"));

        Directory.Delete(_temp.File("link"));
        Assert.Equal(SignatureStatus.NotChecked, result.SignatureStatus);
        Assert.Null(result.Sha256);
    }

    [Fact]
    public async Task Deleted_or_locked_file_is_reported_as_error()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier);

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Equal(SignatureStatus.Error, inspector.Inspect(path).SignatureStatus);
        }

        File.Delete(path);
        Assert.Equal(SignatureStatus.Error, inspector.Inspect(path).SignatureStatus);
    }

    private string Write(string name, string content)
    {
        File.WriteAllText(_temp.File(name), content);
        return _temp.File(name);
    }

    private sealed class Verifier : ISignatureVerifier
    {
        public int Calls { get; private set; }

        public Action? OnVerify { get; set; }

        public SignatureResult Verify(string path, SafeFileHandle handle)
        {
            Calls++;
            OnVerify?.Invoke();
            return new SignatureResult(SignatureStatus.Valid, "Test", null);
        }
    }
}
