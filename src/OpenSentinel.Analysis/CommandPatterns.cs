using System.Text;
using System.Text.RegularExpressions;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Erkennt verschleierte oder nachladende Befehle. Die Kommandozeile selbst wird nie weitergegeben, nur der
/// Name des Musters.
/// </summary>
internal static partial class CommandPatterns
{
    public static LocalText? Find(string programName, string? commandLine)
    {
        if (commandLine is null)
        {
            return null;
        }

        // Laufzeitbibliotheken deuten doppelte Anführungszeichen verschieden; es genügt, wenn eine Lesart auffällt.
        return Find(programName, commandLine, Arguments(commandLine, staysQuoted: false))
            ?? Find(programName, commandLine, Arguments(commandLine, staysQuoted: true));
    }

    private static LocalText? Find(string programName, string commandLine, List<string> arguments)
    {
        if (programName == "certutil")
        {
            return arguments.Any(argument => Option(argument) == "urlcache") ? LocalText.Of("command.certutil") : null;
        }

        if (programName is not ("powershell" or "pwsh"))
        {
            return null;
        }

        var hidden = false;
        for (var i = 0; i < arguments.Count; i++)
        {
            // Der Wert steht im nächsten Argument oder nach einem Doppelpunkt.
            var parts = Option(arguments[i]).Split(':', 2);
            var option = parts[0];
            var value = (parts.Length > 1 ? parts[1] : i + 1 < arguments.Count ? arguments[i + 1] : "").Trim('"', '\'');
            if (option.Length == 0)
            {
                continue;
            }

            // Danach folgen Skripttext oder Argumente des Skripts.
            if ("command".StartsWith(option, StringComparison.Ordinal) || "file".StartsWith(option, StringComparison.Ordinal))
            {
                break;
            }

            if (option == "ec" || "encodedcommand".StartsWith(option, StringComparison.Ordinal))
            {
                return LocalText.Of("command.encoded");
            }

            hidden |= "windowstyle".StartsWith(option, StringComparison.Ordinal)
                // PowerShell nimmt auch den Zahlenwert und eindeutige Abkürzungen.
                && value.Length > 0 && (value == "1" || "hidden".StartsWith(value, StringComparison.OrdinalIgnoreCase));
        }

        return hidden && Download().IsMatch(commandLine) ? LocalText.Of("command.hiddenDownload") : null;
    }

    // PowerShell behandelt Halbgeviert-, Geviert- und waagerechten Strich wie „-“.
    private static string Option(string argument) =>
        argument.Length > 1 && argument[0] is '-' or '/' or '\u2013' or '\u2014' or '\u2015' ? argument[1..].ToLowerInvariant() : "";

    /// <summary>
    /// Zerlegt wie CommandLineToArgvW, ohne den Programmnamen: Anführungszeichen mitten im Argument verschwinden,
    /// und Leerzeichen im Programmpfad ergeben keine Optionen.
    /// </summary>
    /// <param name="staysQuoted">Ob ein doppeltes Anführungszeichen den Bereich offen lässt, wie bei neueren Laufzeitbibliotheken.</param>
    internal static List<string> Arguments(string commandLine, bool staysQuoted)
    {
        var position = 0;
        var quoted = false;
        while (position < commandLine.Length && (quoted || commandLine[position] is not (' ' or '\t')))
        {
            quoted ^= commandLine[position++] == '"';
        }

        var result = new List<string>();
        while (true)
        {
            while (position < commandLine.Length && commandLine[position] is ' ' or '\t')
            {
                position++;
            }

            if (position >= commandLine.Length)
            {
                return result;
            }

            var argument = new StringBuilder();
            quoted = false;
            while (position < commandLine.Length && (quoted || commandLine[position] is not (' ' or '\t')))
            {
                var backslashes = 0;
                while (position < commandLine.Length && commandLine[position] == '\\')
                {
                    backslashes++;
                    position++;
                }

                if (position >= commandLine.Length || commandLine[position] != '"')
                {
                    argument.Append('\\', backslashes);
                    if (backslashes == 0)
                    {
                        argument.Append(commandLine[position++]);
                    }

                    continue;
                }

                // Vor einem Anführungszeichen stehen zwei umgekehrte Schrägstriche für einen.
                argument.Append('\\', backslashes / 2);
                position++;
                if (backslashes % 2 == 1)
                {
                    argument.Append('"');
                }
                else if (quoted && position < commandLine.Length && commandLine[position] == '"')
                {
                    argument.Append('"');
                    position++;
                    quoted = staysQuoted;
                }
                else
                {
                    quoted = !quoted;
                }
            }

            result.Add(argument.ToString());
        }
    }

    [GeneratedRegex(
        @"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex Download();
}
