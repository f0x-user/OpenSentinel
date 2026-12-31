using System.Globalization;
using System.IO;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Anzeigeformen. Alle Texte vom Dienst laufen hier oder direkt durch <see cref="DisplayText.Clean"/>.</summary>
internal static class Format
{
    public static readonly CultureInfo German = CultureInfo.GetCultureInfo("de-DE");

    public static string Time(DateTime utc, TimeProvider time) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), time.LocalTimeZone)
            .ToString("dd.MM.yyyy HH:mm:ss", German);

    public static string Text(string? value) => value is null ? "" : DisplayText.Clean(value);

    /// <summary>Dateiname des Programms; „unbekannt“, wenn kein Pfad bekannt ist.</summary>
    public static string Program(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return "unbekannt";
        }

        var clean = DisplayText.Clean(path);
        var name = Path.GetFileName(clean);
        return name.Length > 0 ? name : clean;
    }

    public static string Number(long value) => value.ToString("N0", German);

    public static string Quality(AttributionQuality quality) => quality switch
    {
        AttributionQuality.Exact => "exakt",
        AttributionQuality.Inferred => "abgeleitet",
        _ => "unbekannt",
    };

    public static string Signature(SignatureStatus? status) => status switch
    {
        SignatureStatus.Valid => "gültig",
        SignatureStatus.NotSigned => "nicht signiert",
        SignatureStatus.Invalid => "ungültig",
        SignatureStatus.Error => "Prüfung fehlgeschlagen",
        SignatureStatus.NotChecked => "nicht geprüft",
        _ => "unbekannt",
    };

    public static string Elevated(bool? value) => value switch
    {
        true => "ja",
        false => "nein",
        _ => "unbekannt",
    };

    public static string Duration(TimeSpan span)
    {
        if (span < TimeSpan.Zero)
        {
            span = TimeSpan.Zero;
        }

        return span.TotalDays >= 1 ? $"{(int)span.TotalDays} T. {span.Hours} Std."
            : span.TotalHours >= 1 ? $"{span.Hours} Std. {span.Minutes} Min."
            : $"{span.Minutes} Min.";
    }
}
