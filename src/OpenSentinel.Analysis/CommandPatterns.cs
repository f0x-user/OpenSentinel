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
        for (var i = 0; i < arguments.Length; i++)
        {
            // Der Wert steht im nächsten Argument oder nach einem Doppelpunkt.
            var parts = Option(arguments[i]).Split(':', 2);
            var option = parts[0];
            var value = (parts.Length > 1 ? parts[1] : i + 1 < arguments.Length ? arguments[i + 1] : "").Trim('"', '\'');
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
                // PowerShell nimmt auch den Zahlenwert und eindeutige Abkürzungen.
                && value.Length > 0 && (value == "1" || "hidden".StartsWith(value, StringComparison.OrdinalIgnoreCase));
        }

        return hidden && Download().IsMatch(commandLine) ? "PowerShell mit verstecktem Fenster und Download" : null;
    }

    private static string Option(string argument)
    {
        var text = argument.Trim('"', '\'');
        // PowerShell behandelt Halbgeviert-, Geviert- und waagerechten Strich wie „-“.
        return text.Length > 1 && text[0] is '-' or '/' or '\u2013' or '\u2014' or '\u2015' ? text[1..].ToLowerInvariant() : "";
    }

    [GeneratedRegex(
        @"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex Download();
}
