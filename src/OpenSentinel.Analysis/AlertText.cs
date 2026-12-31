using System.Globalization;
using System.Text;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>Warnung als deutscher Klartext.</summary>
public static class AlertText
{
    private static readonly CultureInfo German = CultureInfo.GetCultureInfo("de-DE");

    public static string Format(Alert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var text = new StringBuilder();
        Line(text, DisplayText.Clean(alert.Title));
        Line(text, $"Stufe: {DisplayText.Level(alert.Level)} ({alert.Score} Punkte)");
        Line(text, $"Sicherheit der Einschätzung: {DisplayText.Certainty(alert.Confidence)}");
        Line(text, $"Programm: {DisplayText.Clean(alert.Program)} (PID {alert.Process.ProcessId})");
        Line(text, $"Zeitraum: {Time(alert.FirstUtc)} bis {Time(alert.LastUtc)}");
        if (alert.Occurrences > 1)
        {
            Line(text, $"Wiederholungen: {alert.Occurrences}");
        }

        Line(text, $"Begründung: {DisplayText.Clean(alert.Reason)}");
        Line(text, "Zeitleiste:");
        for (var i = 0; i < alert.Steps.Count; i++)
        {
            Step(text, i + 1, alert.Steps[i]);
        }

        if (alert.Caveats.Count > 0)
        {
            Line(text, "Einschränkungen:");
            foreach (var caveat in alert.Caveats)
            {
                Line(text, $"- {DisplayText.Clean(caveat)}");
            }
        }

        return text.ToString();
    }

    private static void Step(StringBuilder text, int number, AlertStep step)
    {
        Line(text, $"{number}. {Time(step.TimeUtc)} [{DisplayText.Statement(step.Kind)}] {DisplayText.Clean(step.Text)}");
        Line(text, $"   Programm: {DisplayText.Clean(step.Program)}{(step.Process is { } key ? $" (PID {key.ProcessId})" : "")}");
        if (step.Files.Count > 0)
        {
            var more = step.FileCount > step.Files.Count ? $" (insgesamt {step.FileCount})" : "";
            var label = step.Indicator == IndicatorKind.SystemProfiling ? "Fundstellen" : "Dateien";
            Line(text, $"   {label}{more}: {string.Join(", ", step.Files.Select(DisplayText.Clean))}");
        }

        if (step.Target is { } target)
        {
            Line(text, $"   Ziel: {DisplayText.Clean(target)}");
        }

        if (step.Bytes is { } bytes)
        {
            Line(text, $"   Bytes: {bytes.ToString("N0", German)}");
        }
    }

    private static void Line(StringBuilder text, string line) => text.Append(line).Append('\n');

    private static string Time(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", German);
}
