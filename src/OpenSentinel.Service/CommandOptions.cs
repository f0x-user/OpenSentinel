using System.Globalization;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Was die Befehle ohne Host gemeinsam haben: Optionen, Sprache und Datenordner.</summary>
internal static class CommandOptions
{
    private const string LanguageOption = "--language";

    /// <summary>
    /// Nimmt <c>name wert</c> und <c>name=wert</c> heraus, damit die Konfiguration die übrigen Argumente allein sieht.
    /// Bei mehrfacher Angabe gilt die letzte; ohne Wert ist er leer.
    /// </summary>
    /// <returns>Der Wert, ohne die Option <see langword="null"/>.</returns>
    public static string? Take(ref string[] args, string name)
    {
        string? value = null;
        List<string> rest = [];
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                value = ++i < args.Length ? args[i] : "";
            }
            else if (args[i].StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
            {
                value = args[i][(name.Length + 1)..];
            }
            else
            {
                rest.Add(args[i]);
            }
        }

        args = [.. rest];
        return value;
    }

    /// <summary><c>--language &lt;kürzel&gt;</c> wählt die Sprache, sonst Deutsch.</summary>
    public static bool TryTakeLanguage(ref string[] args, TextWriter error, out CultureInfo culture)
    {
        var language = Take(ref args, LanguageOption);
        var chosen = language is null ? Texts.German : Texts.Culture(language);
        culture = chosen ?? Texts.German;
        if (chosen is null)
        {
            error.WriteLine(
                $"Unbekannte Sprache. Möglich: {LanguageOption} {string.Join(" | ", Texts.Languages.Select(known => known.Name))}");
        }

        return chosen is not null;
    }

    /// <summary>Der konfigurierte Datenordner, ohne ihn anzulegen. Fehler stehen in <paramref name="error"/>.</summary>
    /// <param name="folder">Ordner der Konfigurationsdatei, sonst der des Programms.</param>
    public static bool TryReadDataDirectory(string[] args, TextWriter error, out string directory, string? folder = null)
    {
        directory = "";
        StorageOptions options;
        try
        {
            options = ServiceHost.CreateBuilder(args, folder).Configuration.GetSection(StorageOptions.SectionName)
                .Get<StorageOptions>(binder => binder.ErrorOnUnknownConfiguration = true) ?? new StorageOptions();
        }
        catch (InvalidOperationException exception)
        {
            error.WriteLine($"Ungültige Konfiguration: {exception.Message}");
            return false;
        }

        var validation = new StorageOptionsValidator().Validate(null, options);
        if (validation.Failed)
        {
            error.WriteLine($"Ungültige Konfiguration: {validation.FailureMessage}");
            return false;
        }

        directory = DataDirectory.Resolve(options.DataDirectory);
        return true;
    }
}
