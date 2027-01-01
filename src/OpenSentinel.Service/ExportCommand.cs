using OpenSentinel.Analysis;
using OpenSentinel.Core.Export;
using OpenSentinel.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>
/// Der Befehl <c>export</c>: schreibt die gespeicherten Daten in eine neue ZIP-Datei. Startet keinen Host und keine
/// Überwachung, legt weder Datenordner noch Datenbank an und ändert dort nichts.
/// </summary>
internal static class ExportCommand
{
    public const string Name = "export";

    private const string Usage = "Aufruf: export --output <Datei.zip> [--program <Pfad>] [--language <Kürzel>]";

    // Windows: ERROR_HANDLE_DISK_FULL und ERROR_DISK_FULL.
    private const int HandleDiskFull = unchecked((int)0x80070027);
    private const int DiskFull = unchecked((int)0x80070070);

    /// <param name="args">Die Argumente nach dem Befehl.</param>
    /// <param name="freeBytes">Freier Platz eines Laufwerks; ersetzbar in Tests.</param>
    /// <returns>Ein Wert aus <see cref="ExportExitCode"/>.</returns>
    public static int Run(
        string[] args, TextWriter output, TextWriter error, Func<string, long>? freeBytes = null,
        CancellationToken cancellationToken = default)
    {
        var target = CommandOptions.Take(ref args, "--output");
        var program = CommandOptions.Take(ref args, "--program");
        if (!CommandOptions.TryTakeLanguage(ref args, error, out var culture)
            || !CommandOptions.TryReadDataDirectory(args, error, out var directory))
        {
            return ExportExitCode.Failed;
        }

        if (program is { Length: 0 })
        {
            error.WriteLine(Usage);
            return ExportExitCode.Failed;
        }

        freeBytes ??= root => new DriveInfo(root).AvailableFreeSpace;
        try
        {
            if (string.IsNullOrEmpty(target))
            {
                error.WriteLine(Usage);
                return ExportExitCode.InvalidTarget;
            }

            if (ExportFile.Check(target, directory) is { } reason)
            {
                error.WriteLine(reason);
                return ExportExitCode.InvalidTarget;
            }

            if (!DataExport.HasData(directory))
            {
                error.WriteLine("Keine Daten vorhanden.");
                return ExportExitCode.NoData;
            }

            var root = target[..3];
            if (freeBytes(root) < ExportStream.MinFreeBytes)
            {
                throw new ExportDiskFullException();
            }

            // Ohne Keep verschwindet die Datei beim Freigeben, also bei jedem Fehler und Abbruch.
            using var file = ExportFile.Create(target);
            if (file.CheckLocation(directory) is { } location)
            {
                error.WriteLine(location);
                return ExportExitCode.InvalidTarget;
            }

            var request = new ExportRequest(
                directory, culture, typeof(ExportCommand).Assembly.GetName().Version?.ToString(3) ?? "", DateTime.UtcNow,
                alert => AlertText.Format(alert, culture))
            {
                Program = program is null ? null : new ProgramSelection(program, ProgramPath.Key),
            };
            using (var stream = new ExportStream(file.Stream, () => freeBytes(root), cancellationToken))
            {
                DataExport.Write(stream, request, cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            file.Keep();
            output.WriteLine($"Export gespeichert: {target}");
            return ExportExitCode.Success;
        }
        catch (OperationCanceledException)
        {
            error.WriteLine("Export abgebrochen.");
            return ExportExitCode.Cancelled;
        }
        catch (TargetExistsException exception)
        {
            error.WriteLine(exception.Message);
            return ExportExitCode.TargetExists;
        }
        catch (ReparsePointException exception)
        {
            error.WriteLine(exception.Message);
            return ExportExitCode.InvalidTarget;
        }
        catch (FileNotFoundException)
        {
            error.WriteLine("Den Ordner des Ziels gibt es nicht.");
            return ExportExitCode.InvalidTarget;
        }
        catch (UnauthorizedAccessException)
        {
            error.WriteLine($"Kein Zugriff auf den Datenordner „{directory}“ oder das Ziel. Bitte als Administrator ausführen.");
            return ExportExitCode.AccessDenied;
        }
        catch (IOException exception) when (exception is ExportDiskFullException || exception.HResult is DiskFull or HandleDiskFull)
        {
            error.WriteLine(exception.Message);
            return ExportExitCode.DiskFull;
        }
        catch (Exception exception) when (exception is StorageException or IOException)
        {
            error.WriteLine(exception.Message);
            return ExportExitCode.Failed;
        }
    }
}
