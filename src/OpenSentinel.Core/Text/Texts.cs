using System.Collections;
using System.Globalization;
using System.Resources;

namespace OpenSentinel.Core.Text;

/// <summary>
/// Der Katalog der Texte, die der Dienst nur als Kennung speichert (Texts.resx, neutral Deutsch). Jede weitere
/// Sprache ist eine weitere Datei Texts.&lt;kürzel&gt;.resx; welche es gibt, wird aus den Satelliten ermittelt.
/// </summary>
public static class Texts
{
    private static readonly ResourceManager Manager = new("OpenSentinel.Core.Text.Texts", typeof(Texts).Assembly);
    private static readonly Lazy<IReadOnlyList<CultureInfo>> Available = new(FindLanguages);

    public static CultureInfo German { get; } = CultureInfo.GetCultureInfo("de-DE");

    /// <summary>Die vorhandenen Sprachen als neutrale Kulturen, Deutsch zuerst.</summary>
    public static IReadOnlyList<CultureInfo> Languages => Available.Value;

    /// <summary>
    /// Die Kultur für Texte, Zahlen und Daten einer vorhandenen Sprache oder <see langword="null"/>. Englisch gilt
    /// britisch, damit Tag und Monat nicht vertauscht gelesen werden.
    /// </summary>
    public static CultureInfo? Culture(string language)
    {
        var found = Languages.FirstOrDefault(culture => culture.Name.Equals(language, StringComparison.OrdinalIgnoreCase));
        return found?.Name switch
        {
            null => null,
            "de" => German,
            "en" => CultureInfo.GetCultureInfo("en-GB"),
            var name => CultureInfo.GetCultureInfo(CultureInfo.CreateSpecificCulture(name).Name),
        };
    }

    /// <summary>Die Vorlage zur Kennung oder <see langword="null"/>, wenn es sie nicht gibt.</summary>
    public static string? Find(string id, CultureInfo culture) => Manager.GetString(id, culture);

    public static string Get(string id, CultureInfo culture) => Find(id, culture) ?? id;

    /// <summary>
    /// Setzt die Werte in die Vorlage ein. Eine unbekannte Kennung oder unpassende Platzhalter ergeben Kennung oder
    /// Vorlage mit den Werten dahinter; die Methode wirft dann nicht.
    /// </summary>
    public static string Format(CultureInfo culture, string id, params object[] arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        var template = Find(id, culture);
        if (template is not null)
        {
            try
            {
                return arguments.Length == 0 ? template : string.Format(culture, template, arguments);
            }
            catch (FormatException)
            {
                // Die Werte kommen aus der Datenbank und können zu wenige sein.
            }
        }

        var text = template ?? id;
        return arguments.Length == 0 ? text : $"{text} ({string.Join(", ", arguments)})";
    }

    /// <summary>Alle Kennungen einer Sprache.</summary>
    public static IReadOnlyDictionary<string, string> Entries(CultureInfo culture)
    {
        var set = Manager.GetResourceSet(culture, createIfNotExists: true, tryParents: false);
        return set is null
            ? new Dictionary<string, string>()
            : set.Cast<DictionaryEntry>().ToDictionary(entry => (string)entry.Key, entry => (string)entry.Value!);
    }

    /// <summary>Alle Kennungen, deren Text in irgendeiner Sprache den Suchbegriff enthält.</summary>
    public static IReadOnlyList<string> Search(string term)
    {
        ArgumentException.ThrowIfNullOrEmpty(term);
        return
        [
            .. Languages.SelectMany(Entries)
                .Where(entry => entry.Value.Contains(term, StringComparison.OrdinalIgnoreCase))
                .Select(entry => entry.Key)
                .Distinct()
                .Order(StringComparer.Ordinal),
        ];
    }

    private static List<CultureInfo> FindLanguages()
    {
        // Eine eigene Instanz: Der gemeinsame Verwalter merkt sich auch Rückfälle wie „de-DE“ als vorhandenen Satz.
        var probe = new ResourceManager(Manager.BaseName, typeof(Texts).Assembly);
        return
        [
            .. CultureInfo.GetCultures(CultureTypes.AllCultures)
                .Where(culture => culture.Name.Length > 0
                    && probe.GetResourceSet(culture, createIfNotExists: true, tryParents: false) is not null)
                .OrderBy(culture => culture.Name != "de")
                .ThenBy(culture => culture.NativeName, StringComparer.OrdinalIgnoreCase),
        ];
    }
}
