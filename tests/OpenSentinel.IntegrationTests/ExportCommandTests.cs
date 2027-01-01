using System.Diagnostics;
using System.IO.Compression;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Export;
using OpenSentinel.Core.Processes;
using OpenSentinel.Service;
using OpenSentinel.Storage;
using OpenSentinel.UI.Export;

namespace OpenSentinel.IntegrationTests;

/// <summary>Der Befehl <c>export</c> mit eigenem Daten- und Zielordner; ohne Adminrechte und ohne Host.</summary>
public sealed class ExportCommandTests : IDisposable
{
    private static readonly DateTime Now = DateTime.UtcNow.AddHours(-1);

    private readonly string _root = Directory.CreateTempSubdirectory("OpenSentinel-").FullName;

    public ExportCommandTests()
    {
        Directory.CreateDirectory(Data);
        Directory.CreateDirectory(Out);
    }

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private string Data => Path.Combine(_root, "daten");

    private string Out => Path.Combine(_root, "ziel");

    private string Target => Path.Combine(Out, "export.zip");

    public void Dispose()
    {
        // Verknüpfungen zuerst, damit das Aufräumen ihnen nicht folgt.
        foreach (var link in new DirectoryInfo(_root).GetDirectories().Where(folder => folder.LinkTarget is not null))
        {
            link.Delete();
        }

        Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public void Writes_a_complete_zip_and_changes_nothing_in_the_data_directory()
    {
        Fill();
        var database = File.ReadAllBytes(Path.Combine(Data, ProcessStore.FileName));

        var (code, output, error) = Run("--output", Target);

        Assert.Equal((ExportExitCode.Success, ""), (code, error));
        Assert.Contains(Target, output, StringComparison.Ordinal);
        Assert.Contains("tool.exe", Read(Target, "processes.jsonl"), StringComparison.Ordinal);
        Assert.Contains("anderes.exe", Read(Target, "processes.jsonl"), StringComparison.Ordinal);
        Assert.Equal(database, File.ReadAllBytes(Path.Combine(Data, ProcessStore.FileName)));
        // Höchstens die Begleitdateien, die SQLite selbst zum Lesen braucht; keine davon enthält Neues.
        var files = Directory.GetFiles(Data).Select(file => Path.GetFileName(file)!).ToList();
        Assert.Empty(files.Except([ProcessStore.FileName, ProcessStore.FileName + "-wal", ProcessStore.FileName + "-shm"]));
        Assert.All(
            files.Where(file => file.EndsWith("-wal", StringComparison.Ordinal)),
            file => Assert.Equal(0, new FileInfo(Path.Combine(Data, file)).Length));
    }

    [Fact]
    public void Selects_a_program_and_a_language()
    {
        Fill();

        var (code, _, _) = Run($"--output={Target}", "--program", @"c:\apps\TOOL.exe", "--language", "en");

        Assert.Equal(ExportExitCode.Success, code);
        Assert.DoesNotContain("anderes.exe", Read(Target, "processes.jsonl"), StringComparison.Ordinal);
        Assert.Contains("tool.exe", Read(Target, "processes.jsonl"), StringComparison.Ordinal);
        Assert.Contains("Selection: program", Read(Target, "summary.txt"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("export.zip")]
    [InlineData(@"..\export.zip")]
    [InlineData(@"\\server\freigabe\export.zip")]
    [InlineData(@"\\?\{out}\export.zip")]
    [InlineData(@"\\.\{out}\export.zip")]
    [InlineData(@"\??\{out}\export.zip")]
    [InlineData(@"{out}/export.zip")]
    [InlineData(@"{out}\export.txt")]
    [InlineData(@"{out}\.zip")]
    [InlineData(@"{out}\export.zip.")]
    [InlineData(@"{out}\export.zip ")]
    [InlineData(@"{out}\datei.txt:export.zip")]
    [InlineData(@"{out}\export.zip::$DATA")]
    [InlineData(@"{out}\..\ziel\export.zip")]
    [InlineData(@"{out}\.\export.zip")]
    [InlineData(@"{out}\\export.zip")]
    [InlineData(@"{out}.\export.zip")]
    [InlineData(@"{out} \export.zip")]
    [InlineData(@"{out}\CON.zip")]
    [InlineData(@"{out}\com1.export.zip")]
    [InlineData(@"{out}\nul\export.zip")]
    [InlineData(@"{out}\EXPORT~1.zip")]
    [InlineData(@"{out}\a?.zip")]
    [InlineData(@"{out}\fehlt\export.zip")]
    [InlineData(@"{data}\export.zip")]
    [InlineData(@"{data}\unter\export.zip")]
    public void Refuses_unsuitable_targets(string pattern)
    {
        Fill();
        var target = pattern.Replace("{out}", Out, StringComparison.Ordinal).Replace("{data}", Data, StringComparison.Ordinal);

        var (code, _, error) = Run("--output", target);

        Assert.Equal(ExportExitCode.InvalidTarget, code);
        Assert.NotEmpty(error);
        Assert.Empty(Directory.GetFileSystemEntries(Out));
        Assert.DoesNotContain(Directory.GetFileSystemEntries(Data), file => file.EndsWith(".zip", StringComparison.Ordinal));
    }

    [Fact]
    public void A_missing_output_is_an_invalid_target()
    {
        Assert.Equal(ExportExitCode.InvalidTarget, Run().Code);
        Assert.Equal(ExportExitCode.InvalidTarget, Run("--output").Code);
    }

    [Fact]
    public void Never_overwrites_an_existing_file_or_folder()
    {
        Fill();
        File.WriteAllText(Target, "unverändert");
        var written = File.GetLastWriteTimeUtc(Target);
        Directory.CreateDirectory(Path.Combine(Out, "ordner.zip"));

        Assert.Equal(ExportExitCode.TargetExists, Run("--output", Target).Code);
        Assert.Equal(ExportExitCode.TargetExists, Run("--output", Path.Combine(Out, "ordner.zip")).Code);

        Assert.Equal(("unverändert", written), (File.ReadAllText(Target), File.GetLastWriteTimeUtc(Target)));
    }

    [Fact]
    public async Task Refuses_a_junction_in_the_path()
    {
        Fill();
        var link = Path.Combine(_root, "link");
        await Junction(link, Out);

        var (code, _, error) = Run("--output", Path.Combine(link, "export.zip"));

        Assert.Equal(ExportExitCode.InvalidTarget, code);
        Assert.Contains("Verknüpfung", error, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Fact]
    public async Task Refuses_the_data_directory_even_under_another_name()
    {
        Fill();
        var link = Path.Combine(_root, "datenlink");
        await Junction(link, Data);
        using var error = new StringWriter();

        // Der Vergleich der Zeichen allein hielte beide Ordner für verschieden.
        var code = ExportCommand.Run(
            [$"--OpenSentinel:Storage:DataDirectory={link}", "--output", Path.Combine(Data, "export.zip")],
            TextWriter.Null, error, cancellationToken: Token);

        Assert.Equal(ExportExitCode.InvalidTarget, code);
        Assert.Contains("Datenordner", error.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(Data, "export.zip")));
    }

    [Fact]
    public void Reports_no_data_without_creating_anything()
    {
        Assert.Equal(ExportExitCode.NoData, Run("--output", Target).Code);
        Assert.Empty(Directory.GetFileSystemEntries(Data));

        Directory.Delete(Data);
        Assert.Equal(ExportExitCode.NoData, Run("--output", Target).Code);

        Assert.False(Directory.Exists(Data));
        Assert.Empty(Directory.GetFileSystemEntries(Out));
        Directory.CreateDirectory(Data);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Reports_missing_access_to_data_or_target(bool data)
    {
        Fill();
        var folder = new DirectoryInfo(data ? Data : Out);
        var security = folder.GetAccessControl();
        var rule = new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!,
            data ? FileSystemRights.ListDirectory : FileSystemRights.CreateFiles,
            AccessControlType.Deny);
        security.AddAccessRule(rule);
        folder.SetAccessControl(security);
        try
        {
            Assert.Equal(ExportExitCode.AccessDenied, Run("--output", Target).Code);
        }
        finally
        {
            security.RemoveAccessRule(rule);
            folder.SetAccessControl(security);
        }

        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void Stops_when_the_drive_gets_too_full_and_leaves_no_file(int checksWithSpace)
    {
        Fill();
        var checks = 0;

        var (code, _, error) = Run(
            ["--output", Target], _ => checks++ < checksWithSpace ? ExportStream.MinFreeBytes : ExportStream.MinFreeBytes - 1);

        Assert.Equal(ExportExitCode.DiskFull, code);
        Assert.Contains("Platz", error, StringComparison.Ordinal);
        Assert.Equal(checksWithSpace + 1, checks);
        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void A_cancelled_export_leaves_no_file(int checksBefore)
    {
        // Genug unkomprimierbare Daten, damit der freie Platz auch währenddessen geprüft wird.
        Fill(commandLines: 3000);
        using var cancel = new CancellationTokenSource();
        var checks = 0;
        using var error = new StringWriter();
        if (checksBefore == 0)
        {
            cancel.Cancel();
        }

        var code = ExportCommand.Run(
            [$"--OpenSentinel:Storage:DataDirectory={Data}", "--output", Target], TextWriter.Null, error,
            _ =>
            {
                if (++checks == checksBefore)
                {
                    cancel.Cancel();
                }

                return long.MaxValue;
            },
            cancel.Token);

        Assert.Equal(ExportExitCode.Cancelled, code);
        Assert.Contains("abgebrochen", error.ToString(), StringComparison.Ordinal);
        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Fact]
    public void Other_errors_give_code_one_and_leave_no_file()
    {
        Assert.Equal(ExportExitCode.Failed, Run("--output", Target, "--language", "xx").Code);
        Assert.Equal(ExportExitCode.Failed, Run("--output", Target, "--program", "").Code);
        Assert.Equal(ExportExitCode.Failed, Run("--output", Target, "--OpenSentinel:Storage:Unbekannt=1").Code);

        File.WriteAllText(Path.Combine(Data, ProcessStore.FileName), new string('x', 4096));
        var (code, _, error) = Run("--output", Target);

        Assert.Equal(ExportExitCode.Failed, code);
        Assert.Contains("kann nicht gelesen werden", error, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Fact]
    public async Task The_program_exports_into_a_path_with_special_characters_and_reports_a_cut_off_archive()
    {
        Fill();
        var archive = Path.Combine(Data, "archive-2026-05-01-000001.jsonl.gz");
        using (var gzip = new GZipStream(File.Create(archive), CompressionLevel.Optimal))
        {
            gzip.Write(Encoding.UTF8.GetBytes("{\"table\":\"dns_queries\",\"name\":\""
                + new Random(1).GetString("abcdefgh", 2000) + "\"}\n"));
        }

        using (var stream = File.OpenWrite(archive))
        {
            stream.SetLength(stream.Length - 200);
        }

        var folder = Directory.CreateDirectory(Path.Combine(_root, "Büro & %TEMP% (neu)")).FullName;
        var target = Path.Combine(folder, "Übersicht 1.zip");
        using var process = Start("export", "--output", target, $"--OpenSentinel:Storage:DataDirectory={Data}");

        var error = await process.StandardError.ReadToEndAsync(Token);
        await process.WaitForExitAsync(Token);

        Assert.Equal((ExportExitCode.Success, ""), (process.ExitCode, error));
        Assert.Contains("unvollständig oder beschädigt", Read(target, "summary.txt"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_killed_export_leaves_no_half_file()
    {
        Fill();
        // Eine ausschließliche Sperre hält den Befehl nach dem Anlegen der Datei beim Lesen an.
        using var connection = new SqliteConnection($"Data Source={Path.Combine(Data, ProcessStore.FileName)};Pooling=False");
        connection.Open();
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT";
            command.ExecuteNonQuery();
        }

        using var process = Start("export", "--output", Target, $"--OpenSentinel:Storage:DataDirectory={Data}");
        try
        {
            var watch = Stopwatch.StartNew();
            while (Directory.GetFiles(Out).Length == 0 && !process.HasExited && watch.Elapsed < TimeSpan.FromSeconds(20))
            {
                await Task.Delay(20, Token);
            }

            // Zwischen Anlegen und Vormerken liegen wenige Anweisungen; danach wartet der Befehl an der Sperre.
            await Task.Delay(200, Token);
            Assert.False(process.HasExited, "Der Export endete, statt auf die Datenbank zu warten.");
            Assert.Single(Directory.GetFiles(Out));
            // Niemand sonst kann die Datei öffnen.
            Assert.ThrowsAny<Exception>(() => File.OpenRead(Target));
        }
        finally
        {
            process.Kill();
        }

        await process.WaitForExitAsync(Token);
        // Windows schließt die Handles kurz nach dem Ende; ein Virenscanner kann das Löschen noch kurz aufhalten.
        var ended = Stopwatch.StartNew();
        while (Directory.GetFiles(Out).Length > 0 && ended.Elapsed < TimeSpan.FromSeconds(10))
        {
            await Task.Delay(50, Token);
        }

        Assert.Empty(Directory.GetFileSystemEntries(Out));
    }

    [Fact]
    public async Task Arguments_reach_a_real_process_unchanged()
    {
        var received = Path.Combine(_root, "Argumente über & %TEMP%.json");
        string[] arguments =
        [
            "export", "--output", @"C:\Ordner mit Leerzeichen\Jürgen & Co\100% %TEMP% (neu).zip", "--program",
            @"C:\Apps ^ | < >\a;b,c=d\", "", @"endet mit \", "\"Anführungszeichen\"", @"x\""y",
        ];
        var program = Path.Combine(AppContext.BaseDirectory, "OpenSentinel.TestProgram.exe");

        // Wie beim echten Start, nur ohne die Abfrage nach Adminrechten.
        var code = await ExportShell.RunAsync(ExportShell.StartInfo(program, ["args", received, .. arguments], elevate: false));

        Assert.Equal(3, code);
        Assert.Equal(arguments, JsonSerializer.Deserialize<string[]>(await File.ReadAllTextAsync(received, Token)));
        var elevated = ExportShell.StartInfo(program, arguments, elevate: true);
        Assert.Equal(("runas", true, ProcessWindowStyle.Hidden), (elevated.Verb, elevated.UseShellExecute, elevated.WindowStyle));
        Assert.Equal(arguments, elevated.ArgumentList);
    }

    private static Process Start(params string[] arguments) => Process.Start(new ProcessStartInfo(TestEnvironment.ServiceProgram, arguments)
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        StandardOutputEncoding = Encoding.UTF8,
        StandardErrorEncoding = Encoding.UTF8,
    })!;

    private static async Task Junction(string link, string target)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, target])
        {
            RedirectStandardOutput = true,
        })!;
        await process.WaitForExitAsync(Token);
        Assert.Equal(0, process.ExitCode);
    }

    private static string Read(string zip, string entry)
    {
        using var archive = ZipFile.OpenRead(zip);
        using var reader = new StreamReader(archive.GetEntry(entry)!.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private (int Code, string Output, string Error) Run(params string[] arguments) => Run(arguments, null);

    private (int Code, string Output, string Error) Run(string[] arguments, Func<string, long>? freeBytes)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = ExportCommand.Run(
            [$"--OpenSentinel:Storage:DataDirectory={Data}", .. arguments], output, error, freeBytes, Token);
        return (code, output.ToString(), error.ToString());
    }

    private void Fill(int commandLines = 0)
    {
        var random = new Random(1);
        using var store = new ProcessStore(Data, new StorageOptions(), TimeProvider.System);
        store.Save(
            [
                new ProcessInfo { Key = new ProcessKey(1, Now), ImagePath = @"C:\Apps\tool.exe" },
                new ProcessInfo { Key = new ProcessKey(2, Now), ImagePath = @"C:\Apps\anderes.exe" },
                .. Enumerable.Range(100, commandLines).Select(id => new ProcessInfo
                {
                    Key = new ProcessKey(id, Now),
                    CommandLine = random.GetString("abcdefghijklmnopqrstuvwxyz0123456789", 4000),
                }),
            ],
            [],
            dns: [new DnsQuery(1, Now, Now, "ziel.example", 1, 0, AttributionQuality.Exact, "203.0.113.1", 1)]);
    }
}
