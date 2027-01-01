using System.Globalization;
using System.Text;
using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Core.Text;

/// <summary>Gemeinsame Bausteine für Texte, die Menschen lesen.</summary>
public static class DisplayText
{
    /// <summary>Vorsatz der Fundstelle eines Auskunftsprogramms, wie er gespeichert wird.</summary>
    public const string ProgramSource = "Programm: ";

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

    public static string Level(RiskLevel level, CultureInfo culture) =>
        Texts.Get($"level.{(Enum.IsDefined(level) ? level : RiskLevel.Critical)}", culture);

    public static string Certainty(Confidence confidence, CultureInfo culture) =>
        Texts.Get($"certainty.{(Enum.IsDefined(confidence) ? confidence : Confidence.Low)}", culture);

    public static string Statement(StatementKind kind, CultureInfo culture) =>
        Texts.Get($"statement.{(Enum.IsDefined(kind) ? kind : StatementKind.Hypothesis)}", culture);

    /// <summary>
    /// Eine Fundstelle von Computerdaten. Nur „Programm: name“ enthält ein Wort; so steht es auch in älteren
    /// Warnungen und wird erst hier übersetzt.
    /// </summary>
    public static string Source(string source, CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(source);
        return source.StartsWith(ProgramSource, StringComparison.Ordinal)
            ? Texts.Format(culture, "source.program", source[ProgramSource.Length..])
            : source;
    }

    /// <summary>Datenmenge in 1024er-Schritten, etwa „1,5 MB“.</summary>
    public static string Bytes(long bytes, CultureInfo culture)
    {
        double value = bytes;
        var unit = 0;
        while (Math.Abs(value) >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return $"{value.ToString("#,##0.#", culture)} {Units[unit]}";
    }
}
