using System.Text.Json;
using System.Text.Json.Serialization;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Storage;

/// <summary>
/// Texte in den gespeicherten Einzelheiten einer Warnung. Nachsichtig, anders als auf der Pipe: Vor Schema 8 stand
/// dort der fertige Satz, und Defektes bleibt lesbar, statt alle Warnungen unlesbar zu machen.
/// </summary>
internal sealed class StoredTextConverter : JsonConverter<LocalText>
{
    public override LocalText Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            return LocalText.Literal(reader.GetString()!);
        }

        using var document = JsonDocument.ParseValue(ref reader);
        return LocalText.FromStorage(document.RootElement.GetRawText());
    }

    public override void Write(Utf8JsonWriter writer, LocalText value, JsonSerializerOptions options) =>
        new LocalTextJsonConverter().Write(writer, value, options);
}
