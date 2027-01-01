using System.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Kennung eines Programms über Updates hinweg. Die Eingaben stammen von fremden Programmen;
/// deshalb ohne reguläre Ausdrücke und in linearer Zeit.
/// </summary>
internal static class ProgramPath
{
    private static readonly string[] ProgramExtensions = [".exe", ".dll", ".asar", ".jar", ".node"];

    // Ordner im Benutzerprofil, die sich viele Programme teilen.
    private static readonly HashSet<string> SharedInProfile = new(StringComparer.Ordinal)
    {
        "", "downloads", "desktop", "documents", "appdata", @"appdata\local", @"appdata\locallow", @"appdata\roaming",
        @"appdata\local\programs", "onedrive", @"onedrive\desktop", @"onedrive\documents",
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
