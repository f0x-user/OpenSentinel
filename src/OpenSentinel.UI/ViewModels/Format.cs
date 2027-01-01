using System.Globalization;
using System.IO;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Anzeigeformen. Alle Texte vom Dienst laufen hier, durch <see cref="Localizer.Render"/> oder <see cref="DisplayText.Clean"/>.</summary>
internal static class Format
{
    public static string Time(DateTime utc, TimeProvider time, Localizer text) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), time.LocalTimeZone)
            .ToString("G", text.Culture);

    public static string Text(string? value) => value is null ? "" : DisplayText.Clean(value);

    /// <summary>Dateiname des Programms; „unbekannt“, wenn kein Pfad bekannt ist.</summary>
    public static string Program(string? path, Localizer text)
    {
        if (string.IsNullOrEmpty(path))
        {
            return text["Common.Unknown"];
        }

        var clean = DisplayText.Clean(path);
        var name = Path.GetFileName(clean);
        return name.Length > 0 ? name : clean;
    }

    public static string Number(long value, Localizer text) => value.ToString("N0", text.Culture);

    public static string Bytes(long value, Localizer text) => DisplayText.Bytes(value, text.Culture);

    public static string Quality(AttributionQuality quality, Localizer text) => text[quality switch
    {
        AttributionQuality.Exact => "Quality.Exact",
        AttributionQuality.Inferred => "Quality.Inferred",
        _ => "Quality.Unknown",
    }];

    public static string Signature(SignatureStatus? status, Localizer text) =>
        text[status is { } known && Enum.IsDefined(known) ? $"Signature.{known}" : "Common.Unknown"];

    public static string Elevated(bool? value, Localizer text) => text[value switch
    {
        true => "Common.Yes",
        false => "Common.No",
        _ => "Common.Unknown",
    }];

    public static string Duration(TimeSpan span, Localizer text)
    {
        if (span < TimeSpan.Zero)
        {
            span = TimeSpan.Zero;
        }

        return span.TotalDays >= 1 ? text.Format("Duration.Days", (int)span.TotalDays, span.Hours)
            : span.TotalHours >= 1 ? text.Format("Duration.Hours", span.Hours, span.Minutes)
            : text.Format("Duration.Minutes", span.Minutes);
    }
}
