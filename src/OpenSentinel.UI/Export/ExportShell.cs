using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace OpenSentinel.UI.Export;

/// <summary>Alles, was der Export außerhalb der Oberfläche anstößt: Dialoge, Prozessstart und Windows.</summary>
public interface IExportShell
{
    /// <summary>Hinweis mit „OK“ und „Abbrechen“.</summary>
    bool Confirm(string title, string text);

    /// <returns>Der gewählte Pfad oder <see langword="null"/> bei Abbruch.</returns>
    string? PickTarget(string title, string suggestedName);

    /// <summary>Startet mit Adminrechten und wartet auf das Ende.</summary>
    /// <returns>Der Exitcode.</returns>
    /// <exception cref="System.ComponentModel.Win32Exception">Nicht gestartet, auch bei abgelehnter Abfrage.</exception>
    Task<int> RunElevatedAsync(string executable, IReadOnlyList<string> arguments);

    void OpenFolder(string folder);

    bool FileExists(string path);

    /// <param name="root">Etwa „C:\“.</param>
    DriveType DriveType(string root);

    string? EnvironmentVariable(string name);
}

public sealed class ExportShell : IExportShell
{
    public bool Confirm(string title, string text) =>
        MessageBox.Show(text, title, MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel)
        == MessageBoxResult.OK;

    public string? PickTarget(string title, string suggestedName)
    {
        var dialog = new SaveFileDialog
        {
            Title = title,
            FileName = suggestedName,
            DefaultExt = ".zip",
            Filter = "ZIP|*.zip",
            AddExtension = true,
            // Der Export überschreibt nie; die Rückfrage „ersetzen?“ würde das Gegenteil versprechen.
            OverwritePrompt = false,
        };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }

    // Nicht im Oberflächen-Thread: Der Start wartet, solange Windows nach Adminrechten fragt.
    public Task<int> RunElevatedAsync(string executable, IReadOnlyList<string> arguments) =>
        Task.Run(() => RunAsync(StartInfo(executable, arguments, elevate: true)));

    public void OpenFolder(string folder) =>
        // Mit abschließendem Schrägstrich ist es sicher ein Ordner und keine gleichnamige Programmdatei.
        Process.Start(new ProcessStartInfo(Path.TrimEndingDirectorySeparator(folder) + "\\") { UseShellExecute = true })?.Dispose();

    public bool FileExists(string path) => File.Exists(path);

    public DriveType DriveType(string root) => new DriveInfo(root).DriveType;

    public string? EnvironmentVariable(string name) => Environment.GetEnvironmentVariable(name);

    internal static async Task<int> RunAsync(ProcessStartInfo start)
    {
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Der Prozess wurde nicht gestartet.");
        await process.WaitForExitAsync().ConfigureAwait(false);
        return process.ExitCode;
    }

    /// <summary>Nur mit <c>UseShellExecute</c> fragt Windows nach Adminrechten; die Argumente werden dabei maskiert.</summary>
    internal static ProcessStartInfo StartInfo(string executable, IReadOnlyList<string> arguments, bool elevate)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = true,
            Verb = elevate ? "runas" : "",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = Path.GetDirectoryName(executable),
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        return start;
    }
}
