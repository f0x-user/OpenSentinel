using System.IO;
using System.Text.Json;

namespace OpenSentinel.UI.Settings;

/// <param name="NotifyLevel">Meldestufe: 1 meldet nur Kritisch, 5 auch Information.</param>
/// <param name="Language">Kürzel der gewählten Sprache; ohne Wahl gilt die Anzeigesprache von Windows.</param>
/// <param name="Design">Kennung des gewählten Designs; ohne Wahl gilt das erste aus <c>Design.All</c>.</param>
public sealed record UiSettings(int NotifyLevel = UiSettings.DefaultNotifyLevel, string? Language = null, string? Design = null)
{
    /// <summary>Ab Mittel.</summary>
    public const int DefaultNotifyLevel = 3;
}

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
            var stored = file is { Exists: true, Length: <= MaxBytes }
                ? JsonSerializer.Deserialize<StoredSettings>(File.ReadAllBytes(path))
                : null;
            return stored is null ? new UiSettings() : new UiSettings(Level(stored), stored.Language, DesignId(stored));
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

    // Eine unbrauchbare Stufe ersetzt nur sich selbst, nicht die ganze Datei. Ältere Dateien kennen statt der Stufe nur
    // den Schalter „ab Mittel“: ausgeschaltet entspricht er „ab Hoch“.
    private static int Level(StoredSettings stored) => stored.NotifyLevel switch
    {
        { ValueKind: JsonValueKind.Number } value when value.TryGetInt32(out var level) && level is >= 1 and <= 5 => level,
        null when stored.NotifyMedium is { ValueKind: JsonValueKind.False } => 2,
        _ => UiSettings.DefaultNotifyLevel,
    };

    // Auch eine unbekannte Kennung oder ein falscher Typ ersetzt nur sich selbst.
    private static string? DesignId(StoredSettings stored) =>
        stored.Design is { ValueKind: JsonValueKind.String } value
            ? Designs.Design.All.FirstOrDefault(design => design.Id == value.GetString())?.Id
            : null;

    /// <summary>Die Datei, wie sie gelesen wird; <c>NotifyMedium</c> wird nicht mehr geschrieben.</summary>
    private sealed record StoredSettings(
        JsonElement? NotifyLevel, JsonElement? NotifyMedium, string? Language, JsonElement? Design);
}
