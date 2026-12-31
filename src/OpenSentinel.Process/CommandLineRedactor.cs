using System.Text.RegularExpressions;

namespace OpenSentinel.Processes;

/// <summary>
/// Schwärzt bekannte Muster für Zugangsdaten. Das ist keine Garantie: Anders übergebene Geheimnisse
/// bleiben sichtbar.
/// </summary>
public static class CommandLineRedactor
{
    public const int MaxLength = 8192;
    private const string Mask = "***";
    private const string Failed = "[Kommandozeile entfernt: Schwärzung nicht möglich]";

    // „pwd“ und „pass“ nur am Wortanfang, damit etwa „--bypass“ nicht zählt.
    private const string Name =
        "(?:password|passwd|token|secret|api[-_]?key|access[-_]?key|account[-_]?key|(?<![A-Za-z0-9])(?:pwd|pass))(?![A-Za-z0-9])";

    // Angeführter Wert (auch mit \" innerhalb einer äußeren Zeichenkette) oder Wort.
    private const string Quoted = """\\"(?:(?!\\").)*(?:\\")?|"(?:\\.|[^"\\])*"?|'[^']*'?""";

    private static readonly Regex[] Rules =
    [
        // Zugangsdaten in URLs: schema://benutzer:kennwort@host
        Create("""(?<=://)(?<value>[^/\s"'?#]+)(?=@)"""),
        Create($"""Authorization["']?\s*[:=]\s*["']?(?:(?:Bearer|Basic|Token)\s+)?(?<value>[^\s"']+)"""),
        // Ganzes Argument angeführt, der Wert darf Leerzeichen enthalten: "--password=a b"
        Create($"""(?<=["'])(?:--?|/)[\w.-]*{Name}[=:](?<value>[^"']+)"""),
        Create($"""(?<=["'])[\w.-]*{Name}\s*=(?<value>[^"';]+)"""),
        // Verbindungszeichenfolgen: …;Password=a b;…
        Create($"""(?<=;\s*){Name}\s*=\s*(?<value>[^;"']+)"""),
        // Schalter: --x=y, --x y, /x:y, -x y, auch einzeln angeführt: "--x" "y"
        Create($"""(?<=^|[\s"'])(?:--?|/)[\w.-]*{Name}(?:\\?["'])?(?:[=:]\s*|\s+(?!-))(?<value>{Quoted}|[^\s"']+)"""),
        // Zuweisung ohne Schalter: x=y, x: y, "x":"y"
        Create($"""{Name}(?:\\?["'])?\s*[=:]\s*(?<value>{Quoted}|[^\s"';&]+)"""),
    ];

    public static string Redact(string commandLine)
    {
        ArgumentNullException.ThrowIfNull(commandLine);
        var result = commandLine;
        try
        {
            foreach (var rule in Rules)
            {
                result = rule.Replace(result, ReplaceValue);
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return Failed;
        }

        // Erst nach dem Schwärzen kürzen, sonst könnte ein abgeschnittenes Muster unerkannt bleiben.
        return result.Length <= MaxLength ? result : result[..MaxLength];
    }

    private static string ReplaceValue(Match match)
    {
        var value = match.Groups["value"];
        var start = value.Index - match.Index;
        return string.Concat(match.Value.AsSpan(0, start), Mask, match.Value.AsSpan(start + value.Length));
    }

    private static Regex Create(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
}
