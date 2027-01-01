using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;
using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public sealed partial class FileInspectorTests : IDisposable
{
    private const string AbcHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private readonly TempDirectory _temp = new();
    private readonly Verifier _verifier = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public async Task Hash_and_signature_are_determined_in_the_background()
    {
        var path = Write("a.exe", "abc");
        await using var inspector = new FileInspector(_verifier, imageMatches: (_, _) => true);
        var key = new ProcessKey(1, DateTime.UnixEpoch);

        Assert.True(inspector.TryEnqueue(key, path));
        var result = await inspector.Results.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal((key, new FileInspection(AbcHash, SignatureStatus.Valid, "Test", null, ImageConfirmed: true)), result);
    }

    [Fact]
    public async Task Original_name_is_read_from_a_renamed_copy_of_a_system_program()
    {
        // Nur kopiert und gelesen, nie gestartet.
        var copy = _temp.File("umbenannt.bin");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), copy);
        await using var inspector = new FileInspector(_verifier);

        var first = inspector.Inspect(copy);
        var cached = inspector.Inspect(copy);

        Assert.StartsWith("where.exe", first.OriginalName, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(first, cached);
        Assert.Equal(1, _verifier.Calls);
    }

    [Theory]
    [InlineData(64)]
    [InlineData(1024)]
    [InlineData(8192)]
    public async Task Truncated_program_has_no_original_name_and_is_still_checked(int length)
    {
        var path = _temp.File("kaputt.exe");
        await File.WriteAllBytesAsync(
            path,
            (await File.ReadAllBytesAsync(Path.Combine(Environment.SystemDirectory, "where.exe"), TestContext.Current.CancellationToken))[..length],
            TestContext.Current.CancellationToken);
        await using var inspector = new FileInspector(_verifier);

        var result = inspector.Inspect(path);

        Assert.Null(result.OriginalName);
        Assert.Equal(SignatureStatus.Valid, result.SignatureStatus);
    }

    [Fact]
    public async Task Damaged_resources_do_not_break_the_check()
    {
        var original = await File.ReadAllBytesAsync(
            Path.Combine(Environment.SystemDirectory, "where.exe"), TestContext.Current.CancellationToken);
        var random = new Random(1);
        var path = _temp.File("verbogen.exe");
        await using var inspector = new FileInspector(_verifier);

        for (var run = 0; run < 100; run++)
        {
            var bytes = (byte[])original.Clone();
            for (var i = 0; i < 200; i++)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            await File.WriteAllBytesAsync(path, bytes, TestContext.Current.CancellationToken);

            var result = inspector.Inspect(path);

            Assert.Equal(SignatureStatus.Valid, result.SignatureStatus);
            Assert.True(result.OriginalName is null || result.OriginalName.Length <= 260);
        }
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task Result_is_not_confirmed_if_the_process_changes_but_is_kept(bool before, bool after)
    {
        var path = Write("a.exe", "abc");
        var answers = new Queue<bool>([before, after]);
        var checkedPaths = new List<string>();
        await using var inspector = new FileInspector(_verifier, imageMatches: (_, checkedPath) =>
        {
            checkedPaths.Add(checkedPath);
            return answers.Dequeue();
        });

        inspector.TryEnqueue(new ProcessKey(1, DateTime.UnixEpoch), path);
        var (_, result) = await inspector.Results.ReadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.ImageConfirmed);
        Assert.Equal((AbcHash, SignatureStatus.Valid), (result.Sha256, result.SignatureStatus));
        Assert.Contains("Nicht bestätigt", result.Note.De(), StringComparison.Ordinal);
        Assert.All(checkedPaths, checkedPath => Assert.Equal(path, checkedPath));
    }

    [Fact]
    public async Task Process_is_asked_before_the_file_is_opened_and_after_the_check()
    {
        var path = Write("a.exe", "abc");
        var steps = new List<string>();
        _verifier.OnVerify = () => steps.Add("Signatur");
        await using var inspector = new FileInspector(
            _verifier,
            file =>
            {
                steps.Add("Öffnen");
                return File.OpenHandle(file);
            },
            imageMatches: (_, _) =>
            {
                steps.Add("Prozess");
                return true;
            });

        inspector.TryEnqueue(new ProcessKey(1, DateTime.UnixEpoch), path);
        await inspector.Results.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["Prozess", "Öffnen", "Signatur", "Prozess"], steps);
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
        Assert.Contains("4 GB", result.Note.De(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_is_aborted_after_the_time_limit()
    {
        await using var inspector = new FileInspector(_verifier, maxDuration: TimeSpan.FromMilliseconds(250));
        _verifier.OnVerify = () =>
        {
            // Ein später gestellter Timer statt einer festen Pause: Unter Last verspäten sich beide.
            using var later = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            later.Token.WaitHandle.WaitOne();
        };

        var result = inspector.Inspect(Write("a.exe", "abc"));

        Assert.Equal(SignatureStatus.Error, result.SignatureStatus);
        Assert.Contains("zu lange", result.Note.De(), StringComparison.Ordinal);
        Assert.Equal(AbcHash, result.Sha256);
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
    public async Task Drive_root_opened_by_others_does_not_prevent_the_check()
    {
        // Schreibend geöffnet (FILE_ADD_SUBDIRECTORY darf jeder Benutzer): Das darf keine Prüfung verhindern.
        using var root = CreateFile(Path.GetPathRoot(_temp.File("a"))!, 0x4, 7, 0, 3, 0x02000000, 0);
        Assert.False(root.IsInvalid);
        await using var inspector = new FileInspector(_verifier);

        Assert.Equal(AbcHash, inspector.Inspect(Write("a.exe", "abc")).Sha256);
    }

    [Fact]
    public async Task Held_oplock_does_not_block_the_check()
    {
        var path = Write("a.exe", "abc");
        const uint Overlapped = 0x40000000;
        using var holder = CreateFile(path, 0x80000000, 7, 0, 3, Overlapped, 0);
        Assert.False(holder.IsInvalid);
        var overlapped = Marshal.AllocHGlobal(64);
        try
        {
            Marshal.Copy(new byte[64], 0, overlapped, 64);
            // FSCTL_REQUEST_BATCH_OPLOCK; ERROR_IO_PENDING bedeutet: gewährt.
            Assert.False(DeviceIoControl(holder, 0x00090008, 0, 0, 0, 0, 0, overlapped));
            Assert.Equal(997, Marshal.GetLastPInvokeError());
            await using var inspector = new FileInspector(_verifier);
            var watch = Stopwatch.StartNew();

            var result = await Task.Run(() => inspector.Inspect(path), TestContext.Current.CancellationToken)
                .WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

            Assert.Equal(SignatureStatus.Error, result.SignatureStatus);
            Assert.Contains("zurückgehalten", result.Note.De(), StringComparison.Ordinal);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
        }
        finally
        {
            holder.Dispose();
            // Das Schließen beendet die Anfrage; danach schreibt Windows nicht mehr in den Puffer.
            await Task.Delay(100, CancellationToken.None);
            Marshal.FreeHGlobal(overlapped);
        }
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

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafeFileHandle CreateFile(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(SafeFileHandle file, uint code, nint input, uint inputSize, nint output, uint outputSize, nint returned, nint overlapped);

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
