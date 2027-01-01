using System.Globalization;
using OpenSentinel.Core.Configuration;

namespace OpenSentinel.Service;

/// <summary>Alle Einstellungen als Text, um Änderungen zwischen zwei Starts zu erkennen.</summary>
internal static class ConfigurationSnapshot
{
    public static IReadOnlyDictionary<string, string> Create(
        StorageOptions storage, PacketCaptureOptions capture, AnalysisOptions analysis, InterfaceOptions access) =>
        new Dictionary<string, string>
        {
            [$"{StorageOptions.SectionName}:{nameof(storage.DataDirectory)}"] = storage.DataDirectory,
            [$"{StorageOptions.SectionName}:{nameof(storage.RetentionDays)}"] = Text(storage.RetentionDays),
            [$"{StorageOptions.SectionName}:{nameof(storage.PacketCaptureRetentionHours)}"] = Text(storage.PacketCaptureRetentionHours),
            [$"{StorageOptions.SectionName}:{nameof(storage.MaxTotalSizeMB)}"] = Text(storage.MaxTotalSizeMB),
            [$"{StorageOptions.SectionName}:{nameof(storage.MaxLogFileSizeMB)}"] = Text(storage.MaxLogFileSizeMB),
            [$"{PacketCaptureOptions.SectionName}:{nameof(capture.Enabled)}"] = Text(capture.Enabled),
            [$"{AnalysisOptions.SectionName}:{nameof(analysis.Enabled)}"] = Text(analysis.Enabled),
            // Die Reihenfolge in der Datei ist ohne Bedeutung.
            [$"{AnalysisOptions.SectionName}:{nameof(analysis.AllowedSha256)}"] =
                string.Join(", ", analysis.AllowedSha256.Select(hash => hash.ToUpperInvariant()).Order(StringComparer.Ordinal)),
            [$"{AnalysisOptions.SectionName}:{nameof(analysis.ReportSignedSystemProfiling)}"] =
                Text(analysis.ReportSignedSystemProfiling),
            [$"{InterfaceOptions.SectionName}:{nameof(access.AllowedUserSid)}"] = access.AllowedUserSid,
        };

    private static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Text(bool value) => value ? "true" : "false";
}
