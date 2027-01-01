using System.Globalization;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>
/// Der Befehl <c>alerts</c>: gibt die gespeicherten Warnungen aus. Startet keinen Host und keine Überwachung,
/// legt keinen Ordner und keine Datenbank an.
/// </summary>
internal static class AlertCommand
{
    public const string Name = "alerts";

    /// <param name="args">Die Argumente nach dem Befehl; <c>--language &lt;kürzel&gt;</c> wählt die Sprache, sonst Deutsch.</param>
    /// <returns>Exitcode: 0, auch ohne Daten; 1 bei einem Fehler.</returns>
    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        if (!CommandOptions.TryTakeLanguage(ref args, error, out var culture)
            || !CommandOptions.TryReadDataDirectory(args, error, out var directory))
        {
            return 1;
        }

        try
        {
            // Die Suche meldet fehlende Rechte; File.Exists würde nur „nicht vorhanden“ sagen.
            if (!Directory.Exists(directory) || Directory.GetFiles(directory, ProcessStore.FileName).Length == 0)
            {
                output.WriteLine("Keine Daten vorhanden.");
                return 0;
            }

            Print(AlertReader.Read(directory), output, culture);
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

    private static void Print(IReadOnlyList<Alert> alerts, TextWriter output, CultureInfo culture)
    {
        if (alerts.Count == 0)
        {
            output.WriteLine("Keine Warnungen vorhanden.");
        }

        foreach (var alert in alerts)
        {
            // Die Kennung verbindet die Ausgabe mit der Zeile im Ereignisprotokoll.
            output.WriteLine(Texts.Format(culture, "report.id", alert.Id));
            output.WriteLine(AlertText.Format(alert, culture));
        }
    }
}
