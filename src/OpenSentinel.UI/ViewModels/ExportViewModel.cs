using System.ComponentModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Export;
using OpenSentinel.UI.Export;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

/// <summary>
/// Der Export: Hinweis, Ziel wählen und den Befehl <c>export</c> des Dienstes mit Adminrechten starten. Über die Pipe
/// werden keine Daten geholt. Es läuft immer nur einer. Wird nur vom Oberflächen-Thread benutzt.
/// </summary>
public sealed partial class ExportViewModel : ObservableObject
{
    private const string ServiceProgram = "OpenSentinel.Service.exe";
    private const int MaxNameLength = 40;

    // Win32: ERROR_CANCELLED, die Abfrage nach Adminrechten wurde abgelehnt.
    private const int ElevationRefused = 1223;

    internal static readonly TimeSpan CancelledDuration = TimeSpan.FromSeconds(10);

    private static readonly string[] CloudFolders = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"];

    private readonly IExportShell _shell;
    private readonly TimeProvider _time;
    private readonly Localizer _text;
    private string? _executable;
    private string _lockKey = "Export.NoService";
    private string? _folder;
    private bool _busy;
    private Func<string> _status = () => "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string Status { get; private set; } = "";

    [ObservableProperty]
    public partial bool IsRunning { get; private set; }

    /// <summary>Warum gerade nicht exportiert werden kann; sonst leer.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLocked))]
    public partial string LockReason { get; private set; } = "";

    public ExportViewModel(IExportShell shell, TimeProvider time, Localizer text)
    {
        _shell = shell;
        _time = time;
        _text = text;
        LockReason = text[_lockKey];
    }

    public bool HasStatus => Status.Length > 0;

    public bool IsLocked => LockReason.Length > 0;

    public bool CanOpenFolder => _folder is not null;

    /// <summary>Die EXE laut Dienst; <see langword="null"/> ohne Verbindung.</summary>
    public void SetService(string? executable)
    {
        var usable = executable is not null && IsServiceProgram(executable);
        _executable = usable ? executable : null;
        _lockKey = usable ? "" : executable is null ? "Export.NoService" : "Export.NoProgram";
        LockReason = usable ? "" : _text[_lockKey];
        NotifyCommands();
    }

    public void Relocalize()
    {
        LockReason = _lockKey.Length == 0 ? "" : _text[_lockKey];
        Status = _status();
    }

    // Die Angabe kommt über die geprüfte Pipe; gestartet wird trotzdem nur eine vorhandene Datei dieses Namens auf
    // einem lokalen Laufwerk.
    private bool IsServiceProgram(string path) =>
        IsLocalPath(path)
        && !path.Contains('\0', StringComparison.Ordinal)
        && Path.GetFullPath(path) == path
        && Path.GetFileName(path).Equals(ServiceProgram, StringComparison.OrdinalIgnoreCase)
        && _shell.FileExists(path);

    private bool IsLocalPath(string path) =>
        path is [var drive, ':', '\\', ..] && char.IsAsciiLetter(drive)
        && _shell.DriveType(path[..3]) is DriveType.Fixed or DriveType.Removable;

    private bool CanExportAll() => _executable is not null && !_busy;

    private bool CanExportProgram(string? program) => CanExportAll() && !string.IsNullOrEmpty(program);

    [RelayCommand(CanExecute = nameof(CanExportAll))]
    private Task ExportAllAsync() => ExportAsync(null);

    [RelayCommand(CanExecute = nameof(CanExportProgram))]
    private Task ExportProgramAsync(string? program) => string.IsNullOrEmpty(program) ? Task.CompletedTask : ExportAsync(program);

    [RelayCommand]
    private void OpenFolder()
    {
        if (_folder is not { } folder)
        {
            return;
        }

        try
        {
            _shell.OpenFolder(folder);
        }
        catch (Exception exception) when (exception is Win32Exception or IOException or InvalidOperationException)
        {
            Show("Export.FolderFailed");
        }
    }

    private async Task ExportAsync(string? program)
    {
        if (_busy || _executable is not { } executable)
        {
            return;
        }

        // Schon vor den Dialogen: Sie lassen die Oberfläche weiterlaufen.
        SetBusy(true);
        try
        {
            if (ChooseTarget(program) is not { } target)
            {
                return;
            }

            List<string> arguments = ["export", "--output", target, "--language", _text.Language];
            if (program is not null)
            {
                arguments.AddRange(["--program", program]);
            }

            SetFolder(null);
            IsRunning = true;
            Show("Export.Running");
            var code = await _shell.RunElevatedAsync(executable, arguments);
            ShowResult(code, target);
        }
        catch (Win32Exception exception) when (exception.NativeErrorCode == ElevationRefused)
        {
            ShowCancelled();
        }
        catch (Exception exception) when (exception is Win32Exception or IOException or InvalidOperationException)
        {
            Show("Export.StartFailed");
        }
        finally
        {
            IsRunning = false;
            SetBusy(false);
        }
    }

    // Hinweis, Speichern-Dialog und Prüfung des Ziels. Der Befehl prüft selbst erneut und strenger.
    private string? ChooseTarget(string? program)
    {
        var title = _text[program is null ? "Export.All" : "Export.Program"];
        if (!_shell.Confirm(title, _text["Export.Warning"]) || _shell.PickTarget(title, SuggestName(program)) is not { } target)
        {
            return null;
        }

        if (!IsLocalPath(target))
        {
            Show("Export.LocalOnly");
            return null;
        }

        if (_shell.FileExists(target))
        {
            Show("Export.TargetExists");
            return null;
        }

        var synced = CloudFolders.Select(_shell.EnvironmentVariable).Any(folder => !string.IsNullOrEmpty(folder)
            && target.StartsWith(folder.TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase));
        return !synced || _shell.Confirm(title, _text["Export.OneDrive"]) ? target : null;
    }

    private string SuggestName(string? program)
    {
        var name = _text["Export.NameAll"];
        if (program is not null)
        {
            // Der Name stammt von einem fremden Programm.
            var safe = new string([.. Path.GetFileNameWithoutExtension(program).Take(MaxNameLength)
                .Select(character => char.IsLetterOrDigit(character) || character is '-' or '_' ? character : '_')]);
            name = safe.Length > 0 ? safe : _text["Export.NameProgram"];
        }

        var now = _time.GetLocalNow();
        return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"OpenSentinel-{name}-{now:yyyyMMdd-HHmm}.zip");
    }

    private void ShowResult(int code, string target)
    {
        if (code == ExportExitCode.Success)
        {
            SetFolder(Path.GetDirectoryName(target));
            Show(() => _text.Format("Export.Done", Format.Text(target)));
            return;
        }

        if (code == ExportExitCode.Cancelled)
        {
            ShowCancelled();
            return;
        }

        var key = code switch
        {
            ExportExitCode.NoData => "Export.NoData",
            ExportExitCode.AccessDenied => "Export.AccessDenied",
            ExportExitCode.InvalidTarget => "Export.InvalidTarget",
            ExportExitCode.TargetExists => "Export.TargetExists",
            ExportExitCode.DiskFull => "Export.DiskFull",
            _ => "Export.Failed",
        };
        Show(key);
    }

    // Den Abbruch hat der Benutzer selbst ausgelöst, die Meldung darf von allein verschwinden. Fehler und Erfolg bleiben.
    private void ShowCancelled()
    {
        Show("Export.Cancelled");
        _ = HideLaterAsync(_status);
    }

    // Läuft auf dem Oberflächen-Thread weiter. Eine inzwischen neue Meldung bleibt stehen.
    private async Task HideLaterAsync(Func<string> status)
    {
        await Task.Delay(CancelledDuration, _time);
        if (ReferenceEquals(_status, status))
        {
            Show(() => "");
        }
    }

    private void Show(string key) => Show(() => _text[key]);

    private void Show(Func<string> status)
    {
        _status = status;
        Status = status();
    }

    private void SetFolder(string? folder)
    {
        _folder = folder;
        OnPropertyChanged(nameof(CanOpenFolder));
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        NotifyCommands();
    }

    private void NotifyCommands()
    {
        ExportAllCommand.NotifyCanExecuteChanged();
        ExportProgramCommand.NotifyCanExecuteChanged();
    }
}
