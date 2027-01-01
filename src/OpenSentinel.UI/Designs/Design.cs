using System.Windows;
using System.Windows.Media;

namespace OpenSentinel.UI.Designs;

/// <summary>
/// Ein Design der Oberfläche: eigene Ansichten und Farben in <c>Designs/{Folder}</c>. ViewModels und Texte sind für
/// alle dieselben.
/// </summary>
/// <param name="HasPalettes">Eigene Farben je für hell, dunkel und hohen Kontrast.</param>
public sealed record Design(
    string Id,
    string TextKey,
    string Folder,
    bool HasPalettes,
    Func<MainWindowBase> CreateMainWindow,
    Func<PopupWindowBase> CreatePopupWindow)
{
    private const string Root = "pack://application:,,,/OpenSentinel.UI;component/Designs/";

    /// <summary>Alle Designs; das erste gilt ohne Wahl.</summary>
    public static IReadOnlyList<Design> All { get; } =
    [
        new("classic", "Settings.DesignClassic", "Classic", false,
            () => new Classic.MainWindow(), () => new Classic.PopupWindow()),
        new("modern", "Settings.DesignModern", "Modern", true,
            () => new Modern.MainWindow(), () => new Modern.PopupWindow()),
    ];

    public static Design Find(string? id) => All.FirstOrDefault(design => design.Id == id) ?? All[0];

    /// <summary>
    /// Ersetzt in den Wörterbüchern der Anwendung nur die eines Designs; das von Fluent bleibt an seinem Platz. Passt
    /// schon alles, ändert sich nichts, darum auch zum Abgleichen der Farben.
    /// </summary>
    /// <param name="resources">Die Ressourcen der Anwendung.</param>
    /// <param name="highContrast">Ohne Angabe die Einstellung von Windows.</param>
    public void Apply(ResourceDictionary resources, bool? highContrast = null)
    {
        ArgumentNullException.ThrowIfNull(resources);
        var dictionaries = resources.MergedDictionaries;
        var theme = $"{Root}{Folder}/Theme.xaml";
        var palette = HasPalettes
            ? $"{Root}{Folder}/Palette.{Palette(resources, highContrast ?? SystemParameters.HighContrast)}.xaml"
            : null;
        string[] wanted = palette is null ? [theme] : [palette, theme];

        var current = dictionaries
            .Where(entry => entry.Source?.OriginalString.StartsWith(Root, StringComparison.Ordinal) == true)
            .ToList();
        var sources = current.Select(entry => entry.Source.OriginalString).ToList();
        if (sources.SequenceEqual(wanted))
        {
            return;
        }

        // Wechselt nur die Palette, bleiben die Vorlagen stehen.
        if (palette is not null && sources.Count == 2 && sources[1] == theme)
        {
            dictionaries[dictionaries.IndexOf(current[0])] = Load(palette);
            return;
        }

        foreach (var entry in current)
        {
            dictionaries.Remove(entry);
        }

        // Einzeln, damit die Vorlagen beim Laden die Farben der Palette schon finden.
        foreach (var source in wanted)
        {
            dictionaries.Add(Load(source));
        }
    }

    // Hell oder dunkel zeigt die Schriftfarbe im Wörterbuch von Fluent selbst: Über die Anwendung käme die Farbe der
    // Palette zurück, die den Schlüssel überschreiben darf.
    private static string Palette(ResourceDictionary resources, bool highContrast)
    {
        if (highContrast)
        {
            return "HighContrast";
        }

        var fluent = resources.MergedDictionaries.FirstOrDefault(entry =>
            entry.Source?.OriginalString.Contains("PresentationFramework.Fluent", StringComparison.OrdinalIgnoreCase) == true);
        return fluent?["TextFillColorPrimaryBrush"] is SolidColorBrush { Color: var text } && text.R + text.G + text.B > 384
            ? "Dark"
            : "Light";
    }

    private static ResourceDictionary Load(string source) => new() { Source = new Uri(source, UriKind.Absolute) };
}
