using System.Collections;
using System.Globalization;
using System.Resources;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

/// <summary>Die beiden Kataloge und die Quellen, die sie benutzen.</summary>
public partial class CatalogTests
{
    private static readonly ResourceManager Ui = new("OpenSentinel.UI.Strings", typeof(Localizer).Assembly);

    private static readonly string Sources = FindSources();

    [Fact]
    public void Deutsch_und_Englisch_werden_aus_den_Dateien_ermittelt()
    {
        Assert.Equal(["de", "en"], Texts.Languages.Select(culture => culture.Name));
        Assert.Equal(["Deutsch", "English"], Localizer.Languages.Select(language => language.Name));
        Assert.Equal(("de-DE", "en-GB", null), (Texts.Culture("de")?.Name, Texts.Culture("EN")?.Name, Texts.Culture("fr")?.Name));
    }

    [Fact]
    public void Jede_Sprache_hat_dieselben_Schluessel_und_Platzhalter()
    {
        foreach (var language in Texts.Languages.Where(language => language.Name != "de"))
        {
            Compare(Texts.Entries(Texts.Languages[0]), Texts.Entries(language));
            Compare(Entries(Texts.Languages[0]), Entries(language));
        }
    }

    [Fact]
    public void Jede_Kennung_im_Quellcode_gibt_es()
    {
        var core = Texts.Entries(Texts.Languages[0]);
        var ui = Entries(Texts.Languages[0]);
        var prefixes = core.Keys.Concat(ui.Keys).Select(key => key[..key.IndexOf('.')]).ToHashSet(StringComparer.Ordinal);
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in SourceFiles("*.cs").Concat(SourceFiles("*.xaml")))
        {
            var content = File.ReadAllText(file);
            used.UnionWith(Markup().Matches(content).Select(match => match.Groups[1].Value));
            used.UnionWith(Literal().Matches(content)
                .Where(match => prefixes.Contains(match.Groups[2].Value))
                .Select(match => match.Groups[1].Value));
        }

        Assert.True(used.Count > 300, $"Nur {used.Count} Kennungen gefunden.");
        Assert.DoesNotContain(used, key => !core.ContainsKey(key) && !ui.ContainsKey(key));
    }

    [Fact]
    public void Jede_aus_Aufzaehlungen_gebildete_Kennung_gibt_es()
    {
        var core = Texts.Entries(Texts.Languages[0]);
        var ui = Entries(Texts.Languages[0]);
        string[] coreKeys =
        [
            .. Enum.GetValues<RiskLevel>().Select(value => $"level.{value}"),
            .. Enum.GetValues<Confidence>().Select(value => $"certainty.{value}"),
            .. Enum.GetValues<StatementKind>().Select(value => $"statement.{value}"),
            .. Enum.GetValues<IndicatorKind>().Select(value => $"indicator.{value}"),
            .. Enum.GetValues<GapSource>().Select(value => $"source.{value}"),
        ];
        string[] uiKeys =
        [
            .. Enum.GetValues<TimeRange>().Select(value => $"Timeline.{value}"),
            .. Enum.GetValues<TimelineKind>().Select(value => $"TimelineKind.{value}"),
            .. Enum.GetValues<SignatureStatus>().Select(value => $"Signature.{value}"),
        ];

        Assert.DoesNotContain(coreKeys, key => !core.ContainsKey(key));
        Assert.DoesNotContain(uiKeys, key => !ui.ContainsKey(key) && !core.ContainsKey(key));
        Assert.All(
            Enum.GetValues<FileCategory>(),
            category => Assert.True(ui.ContainsKey($"FileCategory.{category}") || ui.ContainsKey("FileCategory.Other")));
    }

    [Fact]
    public void Kein_fester_sichtbarer_Text_im_XAML()
    {
        // Nur Eigennamen und die überall gleiche Abkürzung dürfen fest dastehen; Zeichen wie „·“ enthalten keine Buchstaben.
        string[] allowed = ["OpenSentinel", "PID"];
        string[] visible = ["Text", "Content", "Header", "Title", "ToolTip", "Tag", "AutomationProperties.Name"];
        List<string> found = [];
        var files = SourceFiles("*.xaml").ToList();
        foreach (var file in files)
        {
            // Schriftnamen sieht niemand.
            foreach (var element in XDocument.Load(file).Descendants().Where(element => element.Name.LocalName != "FontFamily"))
            {
                var values = element.Attributes()
                    .Where(attribute => visible.Contains(attribute.Name.LocalName))
                    .Select(attribute => attribute.Value)
                    .Concat(element.Nodes().OfType<XText>().Select(text => text.Value.Trim()));
                if (element.Name.LocalName == "Setter" && visible.Contains((string?)element.Attribute("Property")))
                {
                    values = values.Append((string?)element.Attribute("Value") ?? "");
                }

                found.AddRange(values
                    .Where(value => !value.StartsWith('{') && value.Any(char.IsLetter) && !allowed.Contains(value))
                    .Select(value => $"{Path.GetFileName(file)}: {value}"));
            }
        }

        Assert.True(files.Count >= 8);
        Assert.Empty(found);
    }


    [Fact]
    public void Der_Interpreter_steht_im_richtigen_Fall() => Assert.Equal(
        "Ein unbekanntes Programm hat den Interpreter cmd.exe gestartet.",
        Texts.Format(Texts.German, "step.unfamiliarStartedInterpreter", "cmd.exe"));

    [Theory]
    [InlineData("Alerts.Count", "1 Warnung", "2 Warnungen", "1 alert", "2 alerts")]
    [InlineData("Alerts.CountTruncated", "1 Warnung geladen;", "2 Warnungen geladen;", "1 alert loaded;", "2 alerts loaded;")]
    [InlineData("Overview.Days", "1 Tag", "2 Tage", "1 day", "2 days")]
    [InlineData("Overview.AllowedPrograms", "1 Programm ist", "2 Programme sind", "1 program is", "2 programs are")]
    [InlineData("Processes.Count", "1 laufender Prozess", "2 laufende Prozesse", "1 running process", "2 running processes")]
    [InlineData("Processes.CountTruncated", "1 Prozess;", "2 Prozesse;", "1 process;", "2 processes;")]
    [InlineData("Timeline.Matches", "1 Treffer", "2 Treffer", "1 match", "2 matches")]
    public void Zaehlangaben_kennen_die_Einzahl(string key, string one, string two, string englishOne, string englishTwo)
    {
        var text = new Localizer();
        Check(one, text.Count(key, 1));
        Check(two, text.Count(key, 2));

        text.Language = "en";
        Check(englishOne, text.Count(key, 1));
        Check(englishTwo, text.Count(key, 2));

        // Nach der Zahl und den Wörtern darf nur Satzzeichen oder Leerraum folgen, sonst stünde dort noch die Mehrzahl.
        static void Check(string expected, string actual)
        {
            Assert.StartsWith(expected, actual, StringComparison.Ordinal);
            Assert.False(actual.Length > expected.Length && char.IsLetter(actual[expected.Length]), actual);
        }
    }

    [Fact]
    public void Jede_Einzahl_hat_ihre_Mehrzahl()
    {
        var keys = Texts.Entries(Texts.Languages[0]).Keys.Concat(Entries(Texts.Languages[0]).Keys).ToHashSet(StringComparer.Ordinal);

        var singular = keys.Where(key => key.EndsWith(".One", StringComparison.Ordinal)).ToList();

        Assert.NotEmpty(singular);
        Assert.DoesNotContain(singular, key => !keys.Contains(key[..^".One".Length]));
    }

    private static void Compare(IReadOnlyDictionary<string, string> german, IReadOnlyDictionary<string, string> other)
    {
        Assert.NotEmpty(german);
        Assert.Equal(german.Keys.Order(StringComparer.Ordinal), other.Keys.Order(StringComparer.Ordinal));
        Assert.All(german, entry =>
        {
            Assert.Equal((entry.Key, Placeholders(entry.Value)), (entry.Key, Placeholders(other[entry.Key])));
            Assert.False(string.IsNullOrWhiteSpace(other[entry.Key]), entry.Key);
        });
    }

    private static string Placeholders(string template) =>
        string.Join(" ", Placeholder().Matches(template).Select(match => match.Value).Distinct().Order(StringComparer.Ordinal));

    private static Dictionary<string, string> Entries(CultureInfo culture) =>
        Ui.GetResourceSet(culture, createIfNotExists: true, tryParents: false)!
            .Cast<DictionaryEntry>()
            .ToDictionary(entry => (string)entry.Key, entry => (string)entry.Value!);

    private static IEnumerable<string> SourceFiles(string pattern) => Directory
        .EnumerateFiles(Sources, pattern, SearchOption.AllDirectories)
        .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
            && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    private static string FindSources()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "src", "OpenSentinel.UI")))
        {
            directory = directory.Parent;
        }

        return Path.Combine(directory?.FullName ?? throw new InvalidOperationException("Quellcode nicht gefunden."), "src");
    }

    [GeneratedRegex(@"\{l:T ([A-Za-z0-9.]+)\}")]
    private static partial Regex Markup();

    [GeneratedRegex("\"(([A-Za-z]+)\\.[A-Za-z0-9]+)\"")]
    private static partial Regex Literal();

    [GeneratedRegex(@"\{\d+(:[^}]*)?\}")]
    private static partial Regex Placeholder();
}
