using System.Globalization;
using System.Text;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>Warnung als Klartext.</summary>
public static class AlertText
{
    public static string Format(Alert alert, CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(alert);
        ArgumentNullException.ThrowIfNull(culture);
        var text = new StringBuilder();
        string Catalog(string id, params object[] values) => Texts.Format(culture, id, values);
        string Rendered(LocalText value) => DisplayText.Clean(value.Render(culture));

        Line(text, Rendered(alert.Title));
        Line(text, Catalog("report.level", DisplayText.Level(alert.Level, culture), alert.Score));
        Line(text, Catalog("report.certainty", DisplayText.Certainty(alert.Confidence, culture)));
        Line(text, Catalog("report.program", DisplayText.ProgramWithPid(alert.Program, alert.Process.ProcessId, culture)));
        Line(text, Catalog("report.period", Time(alert.FirstUtc, culture), Time(alert.LastUtc, culture)));
        if (alert.Occurrences > 1)
        {
            Line(text, Catalog("report.repeats", alert.Occurrences));
        }

        Line(text, Catalog("report.reason", Rendered(alert.Reason)));
        Line(text, Catalog("report.timeline"));
        for (var i = 0; i < alert.Steps.Count; i++)
        {
            Step(text, i + 1, alert.Steps[i], culture);
        }

        if (alert.Caveats.Count > 0)
        {
            Line(text, Catalog("report.caveats"));
            foreach (var caveat in alert.Caveats)
            {
                Line(text, $"- {Rendered(caveat)}");
            }
        }

        return text.ToString();
    }

    private static void Step(StringBuilder text, int number, AlertStep step, CultureInfo culture)
    {
        string Catalog(string id, params object[] values) => Texts.Format(culture, id, values);

        Line(text, $"{number}. {Time(step.TimeUtc, culture)} [{DisplayText.Statement(step.Kind, culture)}] {DisplayText.Clean(step.Text.Render(culture))}");
        var program = step.Process is { } key
            ? DisplayText.ProgramWithPid(step.Program, key.ProcessId, culture)
            : DisplayText.Clean(step.Program);
        Line(text, $"   {Catalog("report.stepProgram", program)}");
        if (step.Files.Count > 0)
        {
            var more = step.FileCount > step.Files.Count ? $" {Catalog("report.total", step.FileCount)}" : "";
            var profiling = step.Indicator == IndicatorKind.SystemProfiling;
            var files = step.Files.Select(file => DisplayText.Clean(profiling ? DisplayText.Source(file, culture) : file));
            Line(text, $"   {Catalog(profiling ? "report.locations" : "report.files")}{more}: {string.Join(", ", files)}");
        }

        if (step.Target is { } target)
        {
            Line(text, $"   {Catalog("report.target", DisplayText.Clean(target))}");
        }

        if (step.Bytes is { } bytes)
        {
            Line(text, $"   {Catalog("report.bytes", bytes.ToString("N0", culture))}");
        }
    }

    private static void Line(StringBuilder text, string line) => text.Append(line).Append('\n');

    private static string Time(DateTime utc, CultureInfo culture) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime().ToString("G", culture);
}
