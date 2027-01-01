using System.Text;
using System.Text.Json;
using OpenSentinel.Core.Configuration;

namespace OpenSentinel.Service;

/// <summary>
/// Liest und ersetzt <c>OpenSentinel:Interface:AllowedUserSid</c> in der Konfigurationsdatei. Alles andere bleibt
/// Byte für Byte gleich, auch Kommentare und Einrückung.
/// </summary>
internal static class InterfaceUserSetting
{
    private static readonly string[] Path =
        [.. InterfaceOptions.SectionName.Split(':'), nameof(InterfaceOptions.AllowedUserSid)];

    // Wie die Konfiguration von .NET.
    private static readonly JsonReaderOptions Options = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <exception cref="InvalidDataException">Der Schlüssel fehlt.</exception>
    public static string Read(byte[] content) => Find(content).Value;

    /// <exception cref="InvalidDataException">Der Schlüssel fehlt.</exception>
    public static byte[] Write(byte[] content, string sid)
    {
        var (start, length, _) = Find(content);
        return [.. content[..start], .. JsonSerializer.SerializeToUtf8Bytes(sid), .. content[(start + length)..]];
    }

    private static (int Start, int Length, string Value) Find(byte[] content)
    {
        var preamble = content.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
        var reader = new Utf8JsonReader(content.AsSpan(preamble), Options);
        var names = new List<string>();
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.PropertyName)
            {
                // CurrentDepth zählt das umgebende Objekt mit.
                names.RemoveRange(reader.CurrentDepth - 1, names.Count - (reader.CurrentDepth - 1));
                names.Add(reader.GetString()!);
            }
            else if (reader.TokenType == JsonTokenType.StartArray)
            {
                reader.Skip();
            }
            else if (reader.TokenType == JsonTokenType.String && names.SequenceEqual(Path, StringComparer.OrdinalIgnoreCase))
            {
                var start = (int)reader.TokenStartIndex;
                return (preamble + start, (int)reader.BytesConsumed - start, reader.GetString()!);
            }
        }

        throw new InvalidDataException($"„{string.Join(':', Path)}“ fehlt in der Konfigurationsdatei.");
    }
}
