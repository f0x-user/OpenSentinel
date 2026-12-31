using System.Globalization;
using System.Text;
using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Analysis;

/// <summary>Warnung als deutscher Klartext.</summary>
public static class AlertText
{
    private static readonly CultureInfo German = CultureInfo.GetCultureInfo("de-DE");

    public static string Format(Alert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var text = new StringBuilder();
        Line(text, Clean(alert.Title));
        Line(text, $"Stufe: {Level(alert.Level)} ({alert.Score} Punkte)");
        Line(text, $"Sicherheit der Einschätzung: {Certainty(alert.Confidence)}");
        Line(text, $"Programm: {Clean(alert.Program)} (PID {alert.Process.ProcessId})");
        Line(text, $"Zeitraum: {Time(alert.FirstUtc)} bis {Time(alert.LastUtc)}");
        if (alert.Occurrences > 1)
        {
            Line(text, $"Wiederholungen: {alert.Occurrences}");
        }

        Line(text, $"Begründung: {Clean(alert.Reason)}");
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
                Line(text, $"- {Clean(caveat)}");
            }
        }

        return text.ToString();
    }

    /// <summary>
    /// Ersetzt Steuer-, Format- und Zeilentrennzeichen sowie einzelne Surrogate, damit fremde Namen die
    /// Darstellung nicht verfälschen.
    /// </summary>
    internal static string Clean(string value)
    {
        var clean = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length;)
        {
            if (!Rune.TryGetRuneAt(value, i, out var rune))
            {
                clean.Append('\uFFFD');
                i++;
                continue;
            }

            var unsafeCharacter = Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
            clean.Append(unsafeCharacter ? "\uFFFD" : value.AsSpan(i, rune.Utf16SequenceLength));
            i += rune.Utf16SequenceLength;
        }

        return clean.ToString();
    }

    private static void Step(StringBuilder text, int number, AlertStep step)
    {
        var kind = step.Kind switch
        {
            StatementKind.Observation => "Beobachtet",
            StatementKind.Inference => "Abgeleitet",
            _ => "Hypothese",
        };
        Line(text, $"{number}. {Time(step.TimeUtc)} [{kind}] {Clean(step.Text)}");
        Line(text, $"   Programm: {Clean(step.Program)}{(step.Process is { } key ? $" (PID {key.ProcessId})" : "")}");
        if (step.Files.Count > 0)
        {
            var more = step.FileCount > step.Files.Count ? $" (insgesamt {step.FileCount})" : "";
            Line(text, $"   Dateien{more}: {string.Join(", ", step.Files.Select(Clean))}");
        }

        if (step.Target is { } target)
        {
            Line(text, $"   Ziel: {Clean(target)}");
        }

        if (step.Bytes is { } bytes)
        {
            Line(text, $"   Bytes: {bytes.ToString("N0", German)}");
        }
    }

    private static void Line(StringBuilder text, string line) => text.Append(line).Append('\n');

    private static string Time(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", German);

    private static string Level(RiskLevel level) => level switch
    {
        RiskLevel.Information => "Information",
        RiskLevel.Low => "Niedrig",
        RiskLevel.Medium => "Mittel",
        RiskLevel.High => "Hoch",
        _ => "Kritisch",
    };

    private static string Certainty(Confidence confidence) => confidence switch
    {
        Confidence.High => "Hoch",
        Confidence.Medium => "Mittel",
        _ => "Niedrig",
    };
}
