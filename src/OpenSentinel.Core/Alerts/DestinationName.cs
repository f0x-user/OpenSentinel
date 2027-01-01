namespace OpenSentinel.Core.Alerts;

/// <summary>
/// Gekürzte Ziele: Wechselnde Servernamen desselben Anbieters gelten als ein Ziel. Die Namen stammen von fremden
/// Programmen; deshalb ohne reguläre Ausdrücke und in linearer Zeit.
/// </summary>
public static class DestinationName
{
    /// <summary>Ziel für alle Verbindungen ohne Namen; kann kein Hostname sein.</summary>
    public const string Unnamed = "?";

    // Anbieter, bei denen jeder Kunde eine eigene Unterdomain hat: Erst sie bestimmt das Ziel.
    private static readonly string[] SharedHosts =
    [
        "blob.core.windows.net", "cloudfront.net", "duckdns.org", "firebaseapp.com", "github.io", "gitlab.io", "herokuapp.com",
        "netlify.app", "ngrok-free.app", "onrender.com", "pages.dev", "trycloudflare.com", "vercel.app", "web.app", "workers.dev",
    ];

    // Hier kann zwischen Kunde und Anbieter noch eine Region stehen: Nur der volle Name unterscheidet die Kunden.
    private static readonly string[] RegionalHosts =
        ["amazonaws.com", "azureedge.net", "azurewebsites.net", "cloudapp.azure.com", "ngrok.app", "ngrok.io", "web.core.windows.net"];

    private static readonly HashSet<string> SecondLevel = new(StringComparer.Ordinal)
    {
        "co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "mil",
    };

    /// <summary>
    /// Die letzten zwei Namensteile, bei Länderendungen wie <c>co.uk</c> drei, bei geteilten Anbietern einer mehr als
    /// deren Domain oder der volle Name; Adressen ohne Namen ergeben <see cref="Unnamed"/>.
    /// </summary>
    public static string Shorten(string target)
    {
        ArgumentNullException.ThrowIfNull(target);
        var name = target.TrimEnd('.').ToLowerInvariant();
        // Ohne System.Net: Ein Hostname hat keinen Doppelpunkt (IPv6) und besteht nicht nur aus Ziffern und Punkten (IPv4).
        if (name.Length == 0 || name.Contains(':') || name.All(character => character == '.' || char.IsAsciiDigit(character)))
        {
            return Unnamed;
        }

        if (Array.Exists(RegionalHosts, host => IsBelow(name, host)))
        {
            return name;
        }

        var labels = name.Split('.');
        var count = Array.Find(SharedHosts, host => IsBelow(name, host)) is { } shared
            ? shared.Count(character => character == '.') + 2
            : labels.Length >= 3 && labels[^1].Length == 2 && SecondLevel.Contains(labels[^2]) ? 3 : 2;
        return labels.Length <= count ? name : string.Join('.', labels[^count..]);
    }

    /// <summary>
    /// Wie <see cref="Shorten"/>, aber Adressen ohne Namen bleiben einzeln: Nach einer Bestätigung muss auch eine
    /// weitere Adresse auffallen.
    /// </summary>
    public static string ShortenOrAddress(string target) => Shorten(target) is var name && name != Unnamed ? name : target;

    private static bool IsBelow(string name, string host) =>
        name.Length > host.Length && name[^(host.Length + 1)] == '.' && name.EndsWith(host, StringComparison.Ordinal);
}
