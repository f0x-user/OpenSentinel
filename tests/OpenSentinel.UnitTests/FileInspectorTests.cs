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
        // Ohne Schreibsperre, wie bei einer Änderung über eine eingeblendete Datei.
        await using var inspector = new FileInspector(_verifier, file => File.OpenHandle(file, share: FileShare.ReadWrite));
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

    [Fact]
    public async Task Offline_attribute_does_not_prevent_the_check()
    {
        var path = Write("a.exe", "abc");
        File.SetAttributes(path, FileAttributes.Offline);
        await using var inspector = new FileInspector(_verifier);

        Assert.Equal(AbcHash, inspector.Inspect(path).Sha256);
    }

    [Fact]
    public async Task Oversized_file_is_not_read()
    {
        var path = Write("a.exe", "abc");
        // Belegt keinen Speicherplatz.
        using var process = Process.Start(new ProcessStartInfo("fsutil.exe", ["sparse", "setflag", path]) { RedirectStandardOutput = true })!;
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, process.ExitCode);
        using (var stream = File.OpenWrite(path))
        {
            stream.SetLength((4L * 1024 * 1024 * 1024) + 1);
        }

        await using var inspector = new FileInspector(_verifier);

        var result = inspector.Inspect(path);

        Assert.Equal(SignatureStatus.Error, result.SignatureStatus);
        Assert.Contains("4 GB", result.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_is_aborted_after_the_time_limit()
    {
        await using var inspector = new FileInspector(_verifier, maxDuration: TimeSpan.FromMilliseconds(1));
        _verifier.OnVerify = () => Thread.Sleep(200);

        var result = inspector.Inspect(Write("a.exe", "abc"));

        Assert.Equal(SignatureStatus.Error, result.SignatureStatus);
        Assert.Contains("zu lange", result.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task File_cannot_be_overwritten_during_the_check()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier);
        Exception? failure = null;
        _verifier.OnVerify = () => failure = Record.Exception(() => File.WriteAllText(path, "xyz"));

        Assert.Equal(AbcHash, inspector.Inspect(path).Sha256);
        Assert.IsType<IOException>(failure);
    }

    [Fact]
    public async Task Large_file_does_not_block_small_files()
    {
        var large = Write("gross.exe", "");
        using (var stream = File.OpenWrite(large))
        {
            stream.SetLength((64L * 1024 * 1024) + 1);
        }

        var small = Write("a.exe", "abc");
        using var release = new ManualResetEventSlim();
        _verifier.OnVerifyPath = path =>
        {
            if (path == large)
            {
                release.Wait(TimeSpan.FromSeconds(20));
            }
        };
        await using var inspector = new FileInspector(_verifier);
        var token = TestContext.Current.CancellationToken;

        inspector.TryEnqueue(new ProcessKey(1, DateTime.UnixEpoch), large);
        inspector.TryEnqueue(new ProcessKey(2, DateTime.UnixEpoch), small);

        Assert.Equal(2, (await inspector.Results.ReadAsync(token)).Key.ProcessId);
        release.Set();
        var last = await inspector.Results.ReadAsync(token);
        Assert.Equal((1, SignatureStatus.Valid), (last.Key.ProcessId, last.Result.SignatureStatus));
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

        public Action<string>? OnVerifyPath { get; set; }

        public SignatureResult Verify(string path, SafeFileHandle handle)
        {
            Calls++;
            OnVerify?.Invoke();
            OnVerifyPath?.Invoke(path);
            return new SignatureResult(SignatureStatus.Valid, "Test", null);
        }
    }
}
