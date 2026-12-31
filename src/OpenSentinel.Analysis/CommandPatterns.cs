using System.Text.RegularExpressions;

namespace OpenSentinel.Analysis;

/// <summary>
/// Erkennt verschleierte oder nachladende Befehle. Die Kommandozeile selbst wird nie weitergegeben, nur der
/// Name des Musters.
/// </summary>
internal static partial class CommandPatterns
{
    public static string? Find(string programName, string? commandLine)
    {
        if (commandLine is null)
        {
            return null;
        }

        var arguments = commandLine.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (programName == "certutil")
        {
            return arguments.Any(argument => Option(argument) == "urlcache") ? "certutil mit -urlcache" : null;
        }

        if (programName is not ("powershell" or "pwsh"))
        {
            return null;
        }

        var hidden = false;
        for (var i = 0; i < arguments.Length - 1; i++)
        {
            var option = Option(arguments[i]);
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
                return "PowerShell mit kodiertem Befehl";
            }

            hidden |= "windowstyle".StartsWith(option, StringComparison.Ordinal)
                && arguments[i + 1].Trim('"', '\'').Equals("hidden", StringComparison.OrdinalIgnoreCase);
        }

        return hidden && Download().IsMatch(commandLine) ? "PowerShell mit verstecktem Fenster und Download" : null;
    }

    private static string Option(string argument)
    {
        var text = argument.Trim('"', '\'');
        return text.Length > 1 && text[0] is '-' or '/' ? text[1..].ToLowerInvariant() : "";
    }

    [GeneratedRegex(
        @"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex Download();
}
