using System.IO;
using System.Text.Json;

namespace OpenSentinel.UI.Settings;

/// <param name="NotifyMedium">Hinweise auch für die Stufe Mittel.</param>
/// <param name="Language">Kürzel der gewählten Sprache; ohne Wahl gilt die Anzeigesprache von Windows.</param>
public sealed record UiSettings(bool NotifyMedium = true, string? Language = null);

/// <summary>Einstellungen der Oberfläche als JSON-Datei des Benutzers.</summary>
public sealed class UiSettingsStore(string path)
{
    // Weit mehr als nötig; schützt vor einer untergeschobenen Riesendatei.
    private const long MaxBytes = 64 * 1024;

    public static string DefaultPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OpenSentinel", "ui.json");

    /// <summary>Fehlt die Datei oder ist sie unbrauchbar, gelten die Standardwerte.</summary>
    public UiSettings Load()
    {
        try
        {
            var file = new FileInfo(path);
            return file is { Exists: true, Length: <= MaxBytes }
                ? JsonSerializer.Deserialize<UiSettings>(File.ReadAllBytes(path)) ?? new UiSettings()
                : new UiSettings();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return new UiSettings();
        }
    }

    public void Save(UiSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(settings));
    }
}
