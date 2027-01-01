using System.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Kennung eines Programms über Updates hinweg und gekürzte Ziele. Die Eingaben stammen von fremden Programmen;
/// deshalb ohne reguläre Ausdrücke und in linearer Zeit.
/// </summary>
internal static class ProgramPath
{
    /// <summary>Ziel für alle Verbindungen ohne Namen; kann kein Hostname sein.</summary>
    public const string Unnamed = "?";

    private static readonly string[] ProgramExtensions = [".exe", ".dll", ".asar", ".jar", ".node"];

    // Ordner im Benutzerprofil, die sich viele Programme teilen.
    private static readonly HashSet<string> SharedInProfile = new(StringComparer.Ordinal)
    {
        "", "downloads", "desktop", "documents", "appdata", @"appdata\local", @"appdata\locallow", @"appdata\roaming",
        @"appdata\local\programs", "onedrive", @"onedrive\desktop", @"onedrive\documents",
    };

    // Anbieter, bei denen jeder Kunde eine eigene Unterdomain hat: Erst sie bestimmt das Ziel.
    private static readonly string[] SharedHosts =
    [
        "azureedge.net", "azurewebsites.net", "blob.core.windows.net", "cloudapp.azure.com", "cloudfront.net", "duckdns.org",
        "firebaseapp.com", "github.io", "gitlab.io", "herokuapp.com", "netlify.app", "ngrok-free.app", "ngrok.app", "ngrok.io",
        "onrender.com", "pages.dev", "trycloudflare.com", "vercel.app", "web.app", "workers.dev",
    ];

    private static readonly HashSet<string> SecondLevel = new(StringComparer.Ordinal)
    {
        "co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "mil",
    };

    /// <summary>Pfad klein geschrieben; in Ordnernamen ist jede Versionsnummer durch <c>*</c> ersetzt.</summary>
    public static string Key(string path)
    {
        var lower = path.ToLowerInvariant();
        var folders = lower.LastIndexOf('\\') + 1;
        var result = new StringBuilder(lower.Length);
        var i = 0;
        while (i < folders)
        {
            if (!char.IsAsciiDigit(lower[i]))
            {
                result.Append(lower[i++]);
                continue;
            }

            var end = Digits(lower, i);
            var version = false;
            while (end + 1 < folders && lower[end] == '.' && char.IsAsciiDigit(lower[end + 1]))
            {
                end = Digits(lower, end + 1);
                version = true;
            }

            if (version)
            {
                result.Append('*');
            }
            else
            {
                result.Append(lower, i, end - i);
            }

            i = end;
        }

        return result.Append(lower, folders, lower.Length - folders).ToString();
    }

    /// <summary>Der Ordner eines Pfads ohne abschließenden Schrägstrich, sonst leer.</summary>
    public static string Folder(string path)
    {
        var end = path.LastIndexOf('\\');
        return end > 0 ? path[..end] : "";
    }

    /// <summary>Ob eine Datei dieser Art ein Programm ausmacht. Ohne Allokation, denn jeder Schreibzugriff wird geprüft.</summary>
    public static bool IsProgramFile(string path)
    {
        foreach (var extension in ProgramExtensions)
        {
            if (path.EndsWith(extension, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Ordner, die sich viele Programme teilen; Schreiben darin ist kein Update. Erwartet die Form von <see cref="Key"/>.
    /// </summary>
    public static bool IsShared(string folder, AnalysisSettings settings)
    {
        // Laufwerkswurzel oder kein Laufwerkspfad.
        if (folder.Length <= 3 || folder[1] != ':' || folder.EndsWith(@"\temp", StringComparison.Ordinal))
        {
            return true;
        }

        var rest = folder.AsSpan(2);
        if (rest is @"\users" or @"\programdata" or @"\windows")
        {
            return true;
        }

        foreach (var directory in settings.ProgramDirectories)
        {
            if (folder.AsSpan().Equals(directory.AsSpan().TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        const string Users = @"\users\";
        if (!rest.StartsWith(Users, StringComparison.Ordinal))
        {
            return false;
        }

        var profile = rest[Users.Length..];
        var separator = profile.IndexOf('\\');
        return SharedInProfile.Contains(separator < 0 ? "" : profile[(separator + 1)..].ToString());
    }

    /// <summary>
    /// Die letzten zwei Namensteile, bei Länderendungen wie <c>co.uk</c> drei, bei geteilten Anbietern einer mehr als
    /// deren Domain; Adressen ohne Namen ergeben
    /// <see cref="Unnamed"/>.
    /// </summary>
    public static string Destination(string target)
    {
        var name = target.TrimEnd('.').ToLowerInvariant();
        // Ohne System.Net: Ein Hostname hat keinen Doppelpunkt (IPv6) und besteht nicht nur aus Ziffern und Punkten (IPv4).
        if (name.Length == 0 || name.Contains(':') || name.All(character => character == '.' || char.IsAsciiDigit(character)))
        {
            return Unnamed;
        }

        var labels = name.Split('.');
        var host = Array.Find(SharedHosts, host => name.EndsWith(host, StringComparison.Ordinal)
            && name.Length > host.Length && name[^(host.Length + 1)] == '.');
        var count = host is not null ? host.Count(character => character == '.') + 2 : labels.Length >= 3 && labels[^1].Length == 2 && SecondLevel.Contains(labels[^2]) ? 3 : 2;
        return labels.Length <= count ? name : string.Join('.', labels[^count..]);
    }

    private static int Digits(string text, int start)
    {
        var end = start;
        while (end < text.Length && char.IsAsciiDigit(text[end]))
        {
            end++;
        }

        return end;
    }
}
