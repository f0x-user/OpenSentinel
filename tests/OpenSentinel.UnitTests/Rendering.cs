using OpenSentinel.Core.Text;

namespace OpenSentinel.UnitTests;

/// <summary>Deutscher Wortlaut sprachneutraler Texte, damit Tests ihn ausdrücklich prüfen.</summary>
internal static class Rendering
{
    public static string De(this LocalText? text) => text?.Render(Texts.German) ?? "";

    public static string[] De(this IEnumerable<LocalText> texts) => [.. texts.Select(text => text.Render(Texts.German))];
}
