using System.ComponentModel;
using System.Globalization;
using System.Resources;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UI.Localization;

public sealed record LanguageOption(string Code, string Name)
{
    public override string ToString() => Name;
}

/// <summary>
/// Die Texte der Oberfläche in der gewählten Sprache (Strings.resx, neutral Deutsch). Schlüssel sind nach Seite
/// gruppiert; was es hier nicht gibt, kommt aus dem Katalog in Core. Nur vom Oberflächen-Thread benutzen.
/// </summary>
public sealed class Localizer : INotifyPropertyChanged
{
    private static readonly ResourceManager Manager = new("OpenSentinel.UI.Strings", typeof(Localizer).Assembly);

    /// <summary>Die Instanz, an die das XAML gebunden ist.</summary>
    public static Localizer Current { get; } = new();

    public static IReadOnlyList<LanguageOption> Languages { get; } =
        [.. Texts.Languages.Select(culture => new LanguageOption(culture.Name, culture.NativeName))];

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Nach einem Sprachwechsel, wenn das XAML schon neu gelesen hat.</summary>
    public event Action? Changed;

    public CultureInfo Culture { get; private set; } = Texts.German;

    /// <summary>Kürzel der Sprache. Ein unbekanntes ändert nichts.</summary>
    public string Language
    {
        get => Culture.TwoLetterISOLanguageName;
        set
        {
            if (Texts.Culture(value) is not { } culture || culture.Name == Culture.Name)
            {
                return;
            }

            Culture = culture;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
            Changed?.Invoke();
        }
    }

    public string this[string key] => Manager.GetString(key, Culture) ?? Texts.Get(key, Culture);

    /// <summary>Die gespeicherte Wahl, sonst die Anzeigesprache von Windows, wenn es sie gibt, sonst Englisch.</summary>
    public static string Choose(string? stored, CultureInfo windows)
    {
        ArgumentNullException.ThrowIfNull(windows);
        return new[] { stored, windows.TwoLetterISOLanguageName }
            .FirstOrDefault(language => language is not null && Texts.Culture(language) is not null) ?? "en";
    }

    public string Format(string key, params object[] arguments) => string.Format(Culture, this[key], arguments);

    /// <summary>Eine Zählangabe; bei genau einem gilt die Kennung mit „.One“.</summary>
    public string Count(string key, long count) => Format(count == 1 ? $"{key}.One" : key, count.ToString("N0", Culture));

    /// <summary>Ein Text vom Dienst, bereinigt für die Anzeige.</summary>
    public string Render(LocalText? text) => text is null ? "" : DisplayText.Clean(text.Render(Culture));
}
