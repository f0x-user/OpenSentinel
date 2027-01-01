using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;
using OpenSentinel.Processes;
using OpenSentinel.Service;
using OpenSentinel.Storage;
using OpenSentinel.UI.Settings;

namespace OpenSentinel.IntegrationTests;

public sealed class SetupCommandTests : IDisposable
{
    // Gültige Form, aber auf keinem Rechner vergeben: Kein Test berührt so ein echtes Profil.
    private const string User = "S-1-5-21-1-2-3-1001";
    private const string Other = "S-1-5-21-1-2-3-1002";

    private readonly TestEnvironment _environment = new();
    private readonly string _root = Directory.CreateTempSubdirectory("OpenSentinel-").FullName;
    private readonly string _hive = $@"Software\OpenSentinel-Test-{Guid.NewGuid():N}";
    private readonly StringWriter _error = new();

    private string Folder => Directory.CreateDirectory(Path.Combine(_root, "Service")).FullName;

    private string ConfigurationFile => Path.Combine(Folder, "opensentinel.json");

    [Fact]
    public void Configure_EntersTheUser_AndKeepsEverythingElse()
    {
        Write("");
        var before = File.ReadAllText(ConfigurationFile);

        Assert.Equal(SetupCommand.Success, Run(Target(User), "configure"));

        Assert.Equal(before.Replace("\"AllowedUserSid\" : \"\"", $"\"AllowedUserSid\" : \"{User}\"", StringComparison.Ordinal), File.ReadAllText(ConfigurationFile));
        Assert.Equal([ConfigurationFile], Directory.GetFiles(Folder));
        Assert.Null(RunValue());
    }

    [Fact]
    public void Configure_KeepsAnExistingUser()
    {
        Write(Other);

        Assert.Equal(SetupCommand.Success, Run(Target(User), "configure"));

        Assert.Equal(Other, InterfaceUserSetting.Read(File.ReadAllBytes(ConfigurationFile)));
    }

    [Theory]
    [InlineData(null)]
    // SYSTEM: Der Installer läuft ohne angemeldeten Benutzer.
    [InlineData("S-1-5-18")]
    public void Configure_WithoutUser_ChangesNothing(string? user)
    {
        Write("");

        Assert.Equal(SetupCommand.NoUser, Run(Target(user), "configure", "--autostart"));

        Assert.Equal("", InterfaceUserSetting.Read(File.ReadAllBytes(ConfigurationFile)));
        Assert.Null(RunValue());
    }

    [Fact]
    public void Autostart_IsTheSameEntryAsInTheInterface()
    {
        Write("");
        var target = Target(User);

        Assert.Equal(SetupCommand.Success, Run(target, "configure", "--autostart"));

        Assert.True(new RegistryAutostart(target.InterfaceProgram, $@"{_hive}\{SetupCommand.RunKey}").IsEnabled);
    }

    [Fact]
    public void Remove_DeletesOnlyTheOwnAutostart_AndKeepsTheData()
    {
        Write(User);
        var target = Target(User);
        Assert.Equal(SetupCommand.Success, Run(target, "configure", "--autostart"));
        using (var approved = Registry.CurrentUser.CreateSubKey($@"{_hive}\{SetupCommand.ApprovedKey}"))
        {
            approved.SetValue(SetupCommand.RunValue, new byte[] { 2 });
            approved.SetValue("Anderes", new byte[] { 2 });
        }

        Assert.Equal(SetupCommand.Success, Run(target, "remove"));

        Assert.Null(RunValue());
        using var remaining = Registry.CurrentUser.OpenSubKey($@"{_hive}\{SetupCommand.ApprovedKey}");
        Assert.Equal(["Anderes"], remaining!.GetValueNames());
        Assert.True(File.Exists(ConfigurationFile));
    }

    [Fact]
    public void Remove_KeepsTheAutostartOfAnotherInstallation()
    {
        Write(User);
        using (var run = Registry.CurrentUser.CreateSubKey($@"{_hive}\{SetupCommand.RunKey}"))
        {
            run.SetValue(SetupCommand.RunValue, "\"D:\\Anderswo\\OpenSentinel.UI.exe\" --tray");
        }

        Assert.Equal(SetupCommand.Success, Run(Target(User), "remove"));

        Assert.NotNull(RunValue());
    }

    [Fact]
    public void Remove_WithData_DeletesDataAndConfiguration()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Braucht Administratorrechte.");
        var data = DataDirectory.Prepare(Path.Combine(_root, "daten"));
        File.WriteAllText(Path.Combine(data, ProcessStore.FileName), "x");
        Write(User, data);

        Assert.Equal(SetupCommand.Success, Run(Target(User), "remove", "--delete-data"));

        Assert.False(Directory.Exists(data));
        Assert.False(File.Exists(ConfigurationFile));
    }

    [Fact]
    public void Remove_WithUntrustedDataFolder_DeletesNothing()
    {
        var data = Directory.CreateDirectory(Path.Combine(_root, "daten")).FullName;
        new DirectoryInfo(data).SetAccessControl(OpenToEveryone());
        var file = Path.Combine(data, ProcessStore.FileName);
        File.WriteAllText(file, "x");
        Write(User, data);

        Assert.Equal(SetupCommand.Failed, Run(Target(User), "remove", "--delete-data"));

        Assert.True(File.Exists(file));
        Assert.True(File.Exists(ConfigurationFile));
        Assert.Contains(data, _error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void DeleteOwnFiles_KeepsForeignFiles()
    {
        string[] own =
        [
            "opensentinel.db", "opensentinel.db-wal", "opensentinel.db-shm", "damaged-opensentinel.db",
            "damaged-opensentinel.db-wal", "archive-2026-12-31-000001.jsonl.gz",
        ];
        foreach (var name in own.Append("fremd.txt"))
        {
            File.WriteAllText(Path.Combine(Folder, name), "x");
        }

        Assert.False(DataDirectory.DeleteOwnFiles(Folder));
        Assert.Equal(["fremd.txt"], Directory.GetFiles(Folder).Select(Path.GetFileName));

        File.Delete(Path.Combine(Folder, "fremd.txt"));
        var folder = Folder;
        Assert.True(DataDirectory.DeleteOwnFiles(folder));
        Assert.False(Directory.Exists(folder));
    }

    [Fact]
    public void Delete_RemovesFilesAndEmptyFoldersOnly()
    {
        var file = Path.Combine(Folder, "ui.json");
        File.WriteAllText(file, "x");

        LocalFile.DeleteEmptyDirectory(Folder);
        Assert.True(File.Exists(file));

        var folder = Folder;
        LocalFile.Delete(file);
        LocalFile.Delete(file);
        LocalFile.DeleteEmptyDirectory(folder);
        LocalFile.DeleteEmptyDirectory(folder);
        Assert.False(Directory.Exists(folder));
    }

    [Fact]
    public void Delete_DoesNotFollowJunctions()
    {
        var file = Path.Combine(Folder, "ui.json");
        File.WriteAllText(file, "x");
        var junction = Path.Combine(_root, "umleitung");
        using (var process = System.Diagnostics.Process.Start(
            new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", junction, Folder]) { CreateNoWindow = true })!)
        {
            process.WaitForExit();
            Assert.Equal(0, process.ExitCode);
        }

        Assert.Throws<ReparsePointException>(() => LocalFile.Delete(Path.Combine(junction, "ui.json")));
        Assert.Throws<ReparsePointException>(() => LocalFile.DeleteEmptyDirectory(junction));

        Assert.True(File.Exists(file));
        Directory.Delete(junction);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"OpenSentinel":{"Analysis":{"AllowedUserSid":""}},"Interface":{"AllowedUserSid":""}}""")]
    public void Setting_MissingKey_IsAnError(string content) =>
        Assert.Throws<InvalidDataException>(() => InterfaceUserSetting.Read(Encoding.UTF8.GetBytes(content)));

    [Fact]
    public void Setting_IsFoundInTheShippedConfiguration_AndWithByteOrderMark()
    {
        var shipped = File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(TestEnvironment.ServiceProgram)!, "opensentinel.json"));
        byte[] marked = [.. Encoding.UTF8.Preamble, .. shipped];

        Assert.Equal("", InterfaceUserSetting.Read(shipped));
        Assert.Equal(User, InterfaceUserSetting.Read(InterfaceUserSetting.Write(marked, User)));
    }

    [Fact]
    public void SessionUser_IsTheSignedInAccount()
    {
        var found = SessionUser.Find();
        Assert.SkipWhen(found is null, "An dieser Sitzung ist niemand angemeldet.");

        using var current = WindowsIdentity.GetCurrent();
        Assert.Equal(current.User, found);
        Assert.Equal(
            Path.GetDirectoryName(UiSettingsStore.DefaultPath), SessionUser.LocalSettingsFolder(found.Value), ignoreCase: true);
    }

    [Theory]
    [InlineData]
    [InlineData("remove", "--delete")]
    public void UnknownArguments_DoNothing(params string[] args) => Assert.Equal(SetupCommand.Failed, Run(Target(User), args));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailedComponent_IsReportedAsFailure(bool fails)
    {
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddHostedService(_ => new Component(fails));
        var host = builder.Build();
        var failure = new ServiceFailure(host);
        var stopping = host.Services.GetRequiredService<IHostApplicationLifetime>();
        if (!fails)
        {
            stopping.ApplicationStarted.Register(stopping.StopApplication);
        }

        // Je nach .NET-Version reicht der Host den Fehler weiter.
        await Record.ExceptionAsync(() => host.RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal(fails, failure.Occurred);
    }

    public void Dispose()
    {
        Registry.CurrentUser.DeleteSubKeyTree(_hive, throwOnMissingSubKey: false);
        Directory.Delete(_root, recursive: true);
        _environment.Dispose();
        _error.Dispose();
    }

    private static System.Security.AccessControl.DirectorySecurity OpenToEveryone()
    {
        var security = new System.Security.AccessControl.DirectorySecurity();
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            System.Security.AccessControl.FileSystemRights.FullControl,
            System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None,
            System.Security.AccessControl.AccessControlType.Allow));
        return security;
    }

    private void Write(string sid, string data = "") => File.WriteAllText(
        ConfigurationFile,
        $$"""
        {
          // Kommentar des Benutzers
          "Andere": { "AllowedUserSid": "" },
          "OpenSentinel": {
            "Storage": { "DataDirectory": {{System.Text.Json.JsonSerializer.Serialize(data)}}, "MaxTotalSizeMB":   2048 },
            "Analysis": { "AllowedSha256": [ ] },
            "Interface": { "AllowedUserSid" : "{{sid}}" },
          }
        }
        """);

    private int Run(SetupTarget target, params string[] args) => SetupCommand.Run(args, _error, target);

    private SetupTarget Target(string? user) => new(
        Folder,
        _environment.SessionNames,
        () => user is null ? null : new SecurityIdentifier(user),
        _ => Registry.CurrentUser.CreateSubKey(_hive),
        () => [User]);

    private object? RunValue()
    {
        using var key = Registry.CurrentUser.OpenSubKey($@"{_hive}\{SetupCommand.RunKey}");
        return key?.GetValue(SetupCommand.RunValue);
    }

    private sealed class Component(bool fails) : BackgroundService
    {
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            await Task.Yield();
            if (fails)
            {
                throw new InvalidOperationException("Test");
            }

            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }
}
