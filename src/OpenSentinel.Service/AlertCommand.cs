using OpenSentinel.Analysis;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>
/// Der Befehl <c>alerts</c>: gibt die gespeicherten Warnungen aus. Startet keinen Host und keine Überwachung,
/// legt keinen Ordner und keine Datenbank an.
/// </summary>
internal static class AlertCommand
{
    public const string Name = "alerts";

    /// <param name="args">Die Argumente nach dem Befehl.</param>
    /// <returns>Exitcode: 0, auch ohne Daten; 1 bei einem Fehler.</returns>
    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        StorageOptions options;
        try
        {
            options = ServiceHost.CreateBuilder(args).Configuration.GetSection(StorageOptions.SectionName)
                .Get<StorageOptions>(binder => binder.ErrorOnUnknownConfiguration = true) ?? new StorageOptions();
        }
        catch (InvalidOperationException exception)
        {
            error.WriteLine($"Ungültige Konfiguration: {exception.Message}");
            return 1;
        }

        var validation = new StorageOptionsValidator().Validate(null, options);
        if (validation.Failed)
        {
            error.WriteLine($"Ungültige Konfiguration: {validation.FailureMessage}");
            return 1;
        }

        var directory = DataDirectory.Resolve(options.DataDirectory);
        try
        {
            // Die Suche meldet fehlende Rechte; File.Exists würde nur „nicht vorhanden“ sagen.
            if (!Directory.Exists(directory) || Directory.GetFiles(directory, ProcessStore.FileName).Length == 0)
            {
                output.WriteLine("Keine Daten vorhanden.");
                return 0;
            }

            Print(AlertReader.Read(directory), output);
            return 0;
        }
        catch (UnauthorizedAccessException)
        {
            error.WriteLine($"Kein Zugriff auf den Datenordner „{directory}“. Bitte als Administrator ausführen.");
            return 1;
        }
        catch (Exception exception) when (exception is StorageException or IOException)
        {
            error.WriteLine(exception.Message);
            return 1;
        }
    }

    private static void Print(IReadOnlyList<Alert> alerts, TextWriter output)
    {
        if (alerts.Count == 0)
        {
            output.WriteLine("Keine Warnungen vorhanden.");
        }

        foreach (var alert in alerts)
        {
            // Die Kennung verbindet die Ausgabe mit der Zeile im Ereignisprotokoll.
            output.WriteLine($"Kennung: {alert.Id}");
            output.WriteLine(AlertText.Format(alert));
        }
    }
}
