using System.Globalization;

namespace OpenSentinel.Analysis;

/// <summary>
/// Unterscheidet Adressen im Internet von lokalen und besonderen Adressen. Erwartet die Schreibweise, in der die
/// Netzwerküberwachung Adressen ausgibt. Bewusst ohne <c>System.Net</c>: Die Analyse bindet keine
/// Netzwerkbibliothek ein.
/// </summary>
public static class NetworkScope
{
    private const string Mapped = "::ffff:";

    /// <summary><see langword="false"/> auch für Text, der keine Adresse ist.</summary>
    public static bool IsExternal(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var text = address.AsSpan();
        if (text.StartsWith(Mapped, StringComparison.OrdinalIgnoreCase) && text.Contains('.'))
        {
            text = text[Mapped.Length..];
        }

        return text.Contains(':') ? IsExternalV6(text) : IsExternalV4(text);
    }

    private static bool IsExternalV6(ReadOnlySpan<char> address)
    {
        if (address is "::" or "::1")
        {
            return false;
        }

        // Beginnt die Adresse mit „::“, ist der erste Block null.
        var block = address[..address.IndexOf(':')];
        var first = 0;
        if (block.Length > 0 && !int.TryParse(block, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out first))
        {
            return false;
        }

        return (first & 0xFE00) != 0xFC00 // ULA fc00::/7
            && (first & 0xFFC0) != 0xFE80 // Link-Local
            && (first & 0xFF00) != 0xFF00; // Multicast
    }

    private static bool IsExternalV4(ReadOnlySpan<char> address)
    {
        Span<byte> bytes = stackalloc byte[4];
        var count = 0;
        foreach (var range in address.Split('.'))
        {
            if (count == 4 || !byte.TryParse(address[range], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[count++]))
            {
                return false;
            }
        }

        return count == 4 && bytes[0] switch
        {
            0 or 10 or 127 => false,
            100 => bytes[1] is < 64 or > 127, // CGNAT
            169 => bytes[1] != 254,
            172 => bytes[1] is < 16 or > 31,
            192 => bytes[1] != 168,
            >= 224 and <= 239 => false, // Multicast
            255 => bytes[1] != 255 || bytes[2] != 255 || bytes[3] != 255,
            _ => true,
        };
    }
}
