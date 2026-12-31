using System.Globalization;
using System.Text;
using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Core.Text;

/// <summary>Gemeinsame Bausteine für Texte, die Menschen lesen.</summary>
public static class DisplayText
{
    private static readonly CultureInfo German = CultureInfo.GetCultureInfo("de-DE");
    private static readonly string[] Units = ["B", "KB", "MB", "GB"];

    /// <summary>
    /// Ersetzt Steuer-, Format- und Zeilentrennzeichen sowie einzelne Surrogate, damit fremde Namen die
    /// Darstellung nicht verfälschen.
    /// </summary>
    public static string Clean(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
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

    public static string Level(RiskLevel level) => level switch
    {
        RiskLevel.Information => "Information",
        RiskLevel.Low => "Niedrig",
        RiskLevel.Medium => "Mittel",
        RiskLevel.High => "Hoch",
        _ => "Kritisch",
    };

    public static string Certainty(Confidence confidence) => confidence switch
    {
        Confidence.High => "Hoch",
        Confidence.Medium => "Mittel",
        _ => "Niedrig",
    };

    public static string Statement(StatementKind kind) => kind switch
    {
        StatementKind.Observation => "Beobachtet",
        StatementKind.Inference => "Abgeleitet",
        _ => "Hypothese",
    };

    /// <summary>Datenmenge in 1024er-Schritten, etwa „1,5 MB“.</summary>
    public static string Bytes(long bytes)
    {
        double value = bytes;
        var unit = 0;
        while (Math.Abs(value) >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return $"{value.ToString("#,##0.#", German)} {Units[unit]}";
    }
}
