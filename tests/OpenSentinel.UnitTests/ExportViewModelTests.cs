using System.ComponentModel;
using OpenSentinel.Core.Export;
using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

public sealed class ExportViewModelTests : IDisposable
{
    private const string Program = @"C:\Apps\Büro & Co\über sicht+1.exe";

    private readonly TempDirectory _directory = new();
    private readonly FakeExportShell _shell = new();
    private readonly Localizer _text = new();
    private readonly ExportViewModel _view;

    public ExportViewModelTests()
    {
        _view = new ExportViewModel(_shell, new FixedTime(), _text);
        _view.SetService(SampleData.ServicePath);
    }

    public void Dispose() => _directory.Dispose();

    [Fact]
    public async Task Exports_everything_after_the_warning_and_offers_the_folder()
    {
        await _view.ExportAllCommand.ExecuteAsync(null);

        var warning = Assert.Single(_shell.Confirmations);
        Assert.Contains("Nutzungsprofil", warning, StringComparison.Ordinal);
        Assert.Contains("Alle Programme dieses Benutzers", warning, StringComparison.Ordinal);
        Assert.Contains("Größengrenze", warning, StringComparison.Ordinal);
        Assert.Contains("Adminrechten", warning, StringComparison.Ordinal);
        // Die Testuhr liegt zwei Stunden vor UTC.
        Assert.Equal("OpenSentinel-alles-20261231-1400.zip", Assert.Single(_shell.SuggestedNames));
        var (executable, arguments) = Assert.Single(_shell.Runs);
        Assert.Equal(SampleData.ServicePath, executable);
        Assert.Equal(["export", "--output", _shell.Target!, "--language", "de"], arguments);
        Assert.Equal($"Export gespeichert: {_shell.Target}", _view.Status);
        Assert.True(_view.HasStatus && _view.CanOpenFolder && !_view.IsRunning);

        _view.OpenFolderCommand.Execute(null);
        Assert.Equal([@"C:\Users\Test\Documents"], _shell.Opened);

        _shell.OpenFailure = new Win32Exception(5);
        _view.OpenFolderCommand.Execute(null);
        Assert.Equal(_text["Export.FolderFailed"], _view.Status);
    }

    [Fact]
    public async Task Exports_one_program_in_the_chosen_language_with_a_harmless_file_name()
    {
        _text.Language = "en";

        await _view.ExportProgramCommand.ExecuteAsync(Program);
        await _view.ExportProgramCommand.ExecuteAsync(@"C:\Apps\" + new string('a', 60) + "..%x.exe");
        await _view.ExportProgramCommand.ExecuteAsync(@"C:\Apps\");

        Assert.Equal(
            [
                "OpenSentinel-über_sicht_1-20261231-1400.zip",
                $"OpenSentinel-{new string('a', 40)}-20261231-1400.zip",
                "OpenSentinel-program-20261231-1400.zip",
            ],
            _shell.SuggestedNames);
        Assert.Equal(["export", "--output", _shell.Target!, "--language", "en", "--program", Program], _shell.Runs[0].Arguments);
        Assert.False(_view.ExportProgramCommand.CanExecute(null));
        Assert.False(_view.ExportProgramCommand.CanExecute(""));
    }

    [Fact]
    public async Task Nothing_starts_without_consent_or_target()
    {
        _shell.Answers.Enqueue(false);
        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Empty(_shell.SuggestedNames);

        _shell.Target = null;
        await _view.ExportAllCommand.ExecuteAsync(null);

        Assert.Empty(_shell.Runs);
        Assert.False(_view.HasStatus);
        Assert.True(_view.ExportAllCommand.CanExecute(null));
    }

    [Theory]
    [InlineData(@"\\server\freigabe\export.zip", "Export.LocalOnly")]
    [InlineData(@"N:\export.zip", "Export.LocalOnly")]
    [InlineData(@"C:\vorhanden.zip", "Export.TargetExists")]
    public async Task Refuses_network_drives_and_existing_files(string target, string message)
    {
        _shell.Target = target;
        _shell.Files.Add(@"C:\vorhanden.zip");

        await _view.ExportAllCommand.ExecuteAsync(null);

        Assert.Empty(_shell.Runs);
        Assert.Equal(_text[message], _view.Status);
    }

    [Theory]
    [InlineData("OneDrive")]
    [InlineData("OneDriveConsumer")]
    [InlineData("OneDriveCommercial")]
    public async Task Warns_before_saving_into_a_OneDrive_folder(string variable)
    {
        _shell.Variables[variable] = @"C:\Users\Test\onedrive";
        _shell.Target = @"C:\Users\Test\OneDrive\Dokumente\export.zip";
        _shell.Answers.Enqueue(true);
        _shell.Answers.Enqueue(false);

        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Empty(_shell.Runs);
        Assert.Contains("OneDrive", _shell.Confirmations[1], StringComparison.Ordinal);

        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Single(_shell.Runs);

        // Ein ähnlich benannter Nachbarordner ist keiner.
        _shell.Target = @"C:\Users\Test\OneDriveAlt\export.zip";
        var before = _shell.Confirmations.Count;
        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Equal(before + 1, _shell.Confirmations.Count);
    }

    [Theory]
    [InlineData(ExportExitCode.Failed, "Export.Failed")]
    [InlineData(ExportExitCode.NoData, "Export.NoData")]
    [InlineData(ExportExitCode.AccessDenied, "Export.AccessDenied")]
    [InlineData(ExportExitCode.InvalidTarget, "Export.InvalidTarget")]
    [InlineData(ExportExitCode.TargetExists, "Export.TargetExists")]
    [InlineData(ExportExitCode.DiskFull, "Export.DiskFull")]
    [InlineData(ExportExitCode.Cancelled, "Export.Cancelled")]
    [InlineData(-1073741510, "Export.Failed")]
    public async Task Shows_the_result_of_the_exit_code(int code, string message)
    {
        _shell.Run = () => Task.FromResult(code);

        await _view.ExportAllCommand.ExecuteAsync(null);

        Assert.Equal(_text[message], _view.Status);
        Assert.False(_view.CanOpenFolder);
    }

    [Fact]
    public async Task A_refused_elevation_is_only_a_cancellation()
    {
        _shell.Run = () => Task.FromException<int>(new Win32Exception(1223));
        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Equal("Export abgebrochen.", _view.Status);

        _shell.Run = () => Task.FromException<int>(new Win32Exception(2));
        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Equal(_text["Export.StartFailed"], _view.Status);
        Assert.False(_view.IsRunning);
    }

    [Theory]
    [InlineData(ExportExitCode.Cancelled, true)]
    [InlineData(ExportExitCode.DiskFull, false)]
    [InlineData(ExportExitCode.Success, false)]
    public async Task Only_a_cancellation_disappears_by_itself(int code, bool disappears)
    {
        var time = new ManualTime();
        var view = new ExportViewModel(_shell, time, _text);
        view.SetService(SampleData.ServicePath);
        _shell.Run = () => Task.FromResult(code);

        await view.ExportAllCommand.ExecuteAsync(null);

        Assert.True(view.HasStatus);
        Assert.Equal(disappears ? [ExportViewModel.CancelledDuration] : [], time.Due);
        if (disappears)
        {
            await HiddenAfter(view, time.Elapse);
            Assert.False(view.HasStatus);
        }
    }

    [Fact]
    public async Task An_old_cancellation_does_not_hide_a_newer_message()
    {
        var time = new ManualTime();
        var view = new ExportViewModel(_shell, time, _text);
        view.SetService(SampleData.ServicePath);
        _shell.Run = () => Task.FromException<int>(new Win32Exception(1223));
        await view.ExportAllCommand.ExecuteAsync(null);
        var process = new TaskCompletionSource<int>();
        _shell.Run = () => process.Task;
        var running = view.ExportAllCommand.ExecuteAsync(null);

        time.Elapse();
        await Task.Delay(100, TestContext.Current.CancellationToken);

        Assert.Equal(_text["Export.Running"], view.Status);
        process.SetResult(ExportExitCode.Success);
        await running;
    }

    [Fact]
    public async Task Only_one_export_runs_at_a_time_and_the_status_follows_the_language()
    {
        var process = new TaskCompletionSource<int>();
        _shell.Run = () => process.Task;

        var running = _view.ExportAllCommand.ExecuteAsync(null);

        Assert.True(_view.IsRunning);
        Assert.Equal("Export läuft", _view.Status);
        Assert.False(_view.ExportAllCommand.CanExecute(null));
        Assert.False(_view.ExportProgramCommand.CanExecute(Program));
        await _view.ExportProgramCommand.ExecuteAsync(Program);
        Assert.Single(_shell.Runs);

        // Der Verlust der Verbindung stört den laufenden Export nicht.
        _view.SetService(null);
        _text.Language = "en";
        _view.Relocalize();
        Assert.Equal("Export running", _view.Status);

        process.SetResult(0);
        await running;

        Assert.StartsWith("Export saved: ", _view.Status, StringComparison.Ordinal);
        Assert.False(_view.IsRunning);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("OpenSentinel.Service.exe")]
    [InlineData(@"\\server\freigabe\OpenSentinel.Service.exe")]
    [InlineData(@"N:\OpenSentinel\OpenSentinel.Service.exe")]
    [InlineData(@"C:\OpenSentinel\..\OpenSentinel\OpenSentinel.Service.exe")]
    [InlineData(@"C:\OpenSentinel\boese.exe")]
    [InlineData(@"C:\fehlt\OpenSentinel.Service.exe")]
    public async Task Is_locked_without_a_usable_service_program(string? path)
    {
        if (path is not null && !path.Contains("fehlt", StringComparison.Ordinal))
        {
            _shell.Files.Add(path);
        }

        _view.SetService(path);

        Assert.False(_view.ExportAllCommand.CanExecute(null));
        Assert.False(_view.ExportProgramCommand.CanExecute(Program));
        Assert.True(_view.IsLocked);
        Assert.Equal(_text[path is null ? "Export.NoService" : "Export.NoProgram"], _view.LockReason);
        await _view.ExportAllCommand.ExecuteAsync(null);
        Assert.Empty(_shell.Confirmations);

        _view.SetService(SampleData.ServicePath);
        Assert.False(_view.IsLocked);
        Assert.True(_view.ExportAllCommand.CanExecute(null));
    }

    [Fact]
    public async Task The_main_view_model_takes_the_program_from_the_service_and_locks_without_it()
    {
        var client = new FakeClient();
        var settings = new SettingsViewModel(
            new UiSettingsStore(_directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications());
        var main = new MainViewModel(client, client, new FixedTime(), settings, _shell);

        Assert.Same(main.Export, settings.Export);
        Assert.Same(main.Export, main.Alerts.Export);
        Assert.Same(main.Export, main.Processes.Export);
        Assert.True(main.Export.IsLocked);
        await main.RefreshAsync();
        Assert.False(main.Export.IsLocked);

        main.Alerts.Selected = main.Alerts.Items[0];
        Assert.Equal(SampleData.LongPath, main.Alerts.Detail!.ProgramPath);
        await main.Processes.RefreshAsync();
        main.Processes.Selected = main.Processes.Rows.First(row => row.Pid == 4001);
        Assert.Equal(main.Processes.Detail!.Facts[0].Value, main.Processes.Detail.ProgramPath);

        client.Answer = (_, _) => Task.FromException<PipeResponse>(new ConnectionException(ConnectionFailure.NotRunning));
        await main.RefreshAsync();

        Assert.Equal(_text["Export.NoService"], main.Export.LockReason);
    }

    private static async Task HiddenAfter(ExportViewModel view, Action action)
    {
        var hidden = new TaskCompletionSource();
        view.PropertyChanged += (_, change) =>
        {
            if (change.PropertyName == nameof(ExportViewModel.Status) && view.Status.Length == 0)
            {
                hidden.TrySetResult();
            }
        };
        action();
        await hidden.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    /// <summary>Zeitgeber laufen erst ab, wenn der Test es sagt.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private readonly List<Action> _callbacks = [];

        public List<TimeSpan> Due { get; } = [];

        public void Elapse() => _callbacks.ForEach(callback => callback());

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Due.Add(dueTime);
            _callbacks.Add(() => callback(state));
            return new NoTimer();
        }

        private sealed class NoTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose()
            {
            }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
