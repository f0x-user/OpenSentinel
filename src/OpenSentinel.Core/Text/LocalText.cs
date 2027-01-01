using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenSentinel.Core.Text;

public enum LocalTextKind
{
    /// <summary>Eine Kennung aus dem Katalog mit Werten für ihre Platzhalter.</summary>
    Id,

    /// <summary>Wörtlicher Text, etwa ein Pfad oder Programmname. Nie Vorlage oder Kennung.</summary>
    Literal,

    /// <summary>Eine Zahl, je Kultur mit Tausendertrennzeichen.</summary>
    Number,

    /// <summary>Mit „, “ verbunden.</summary>
    List,

    /// <summary>Mit einem Leerzeichen verbunden.</summary>
    Sentences,
}

/// <summary>
/// Ein Text, der erst bei der Anzeige in eine Sprache übersetzt wird. Unveränderlich, mit Wertgleichheit.
/// Als JSON: <c>{"k":Kennung,"a":[…]}</c>, <c>{"t":Text}</c>, <c>{"n":Zahl}</c>, <c>{"l":[…]}</c> oder <c>{"s":[…]}</c>;
/// in einer Liste stehen wörtliche Texte und Zahlen auch direkt als Zeichenkette oder Zahl.
/// </summary>
[JsonConverter(typeof(LocalTextJsonConverter))]
public sealed class LocalText : IEquatable<LocalText>
{
    // Im JSON sind das höchstens elf Ebenen; so passt jede Nachricht in die Grenze der Pipe.
    public const int MaxDepth = 6;

    private static readonly JsonWriterOptions Storage = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private LocalText(LocalTextKind kind, string value, long number, IReadOnlyList<LocalText> items)
    {
        (Kind, Value, NumberValue, Items) = (kind, value, number, items);
        Depth = items.Count == 0 ? 1 : items.Max(item => item.Depth) + 1;
        if (Depth > MaxDepth)
        {
            throw new ArgumentException("Der Text ist zu tief geschachtelt.", nameof(items));
        }
    }

    public static LocalText Empty { get; } = Literal("");

    public LocalTextKind Kind { get; }

    /// <summary>Die Kennung oder der wörtliche Text, sonst leer.</summary>
    public string Value { get; }

    public long NumberValue { get; }

    /// <summary>Die Werte der Platzhalter oder die Einträge der Liste.</summary>
    public IReadOnlyList<LocalText> Items { get; }

    private int Depth { get; }

    public static LocalText Of(string id, params LocalText[] arguments)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        ArgumentNullException.ThrowIfNull(arguments);
        return new LocalText(LocalTextKind.Id, id, 0, [.. arguments]);
    }

    public static LocalText Literal(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new LocalText(LocalTextKind.Literal, value, 0, []);
    }

    public static LocalText Number(long value) => new(LocalTextKind.Number, "", value, []);

    public static LocalText List(IEnumerable<LocalText> items) => new(LocalTextKind.List, "", 0, [.. items]);

    public static LocalText Sentences(IEnumerable<LocalText> items) => new(LocalTextKind.Sentences, "", 0, [.. items]);

    /// <summary>Die einzelnen Sätze; ein anderer Text ist selbst der einzige.</summary>
    public IReadOnlyList<LocalText> Parts() => Kind == LocalTextKind.Sentences ? Items : [this];

    public string Render(CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(culture);
        return Kind switch
        {
            LocalTextKind.Literal => Value,
            LocalTextKind.Number => NumberValue.ToString("N0", culture),
            LocalTextKind.List => string.Join(", ", Items.Select(item => item.Render(culture))),
            LocalTextKind.Sentences => string.Join(" ", Items.Select(item => item.Render(culture)).Where(text => text.Length > 0)),
            _ => Texts.Format(culture, Value, [.. Items.Select(item => (object)item.Render(culture))]),
        };
    }

    /// <summary>Kürzt jeden wörtlichen Text auf höchstens <paramref name="length"/> Zeichen.</summary>
    public LocalText Shorten(int length) => Kind switch
    {
        LocalTextKind.Literal => Value.Length <= length ? this : Literal(Value[..(length - 1)] + "…"),
        _ when Items.Count == 0 => this,
        _ => new LocalText(Kind, Value, NumberValue, [.. Items.Select(item => item.Shorten(length))]),
    };

    /// <summary>Die Form für Datenbankspalten: immer ein JSON-Objekt.</summary>
    public string ToStorage()
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, Storage))
        {
            Write(writer, nested: false);
        }

        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    /// <summary>
    /// Liest eine Datenbankspalte. Was kein gültiges Objekt ist, etwa ein Satz aus einer älteren Datenbank, gilt
    /// unverändert als wörtlicher Text. Wirft nie wegen des Inhalts.
    /// </summary>
    public static LocalText FromStorage(string stored)
    {
        ArgumentNullException.ThrowIfNull(stored);
        if (stored.StartsWith('{'))
        {
            try
            {
                using var document = JsonDocument.Parse(stored);
                return FromJson(document.RootElement);
            }
            catch (Exception exception) when (exception is JsonException or InvalidOperationException)
            {
                // Dann unten als Text. InvalidOperationException kommt von einzelnen Ersatzzeichen wie „\ud800“.
            }
        }

        return Literal(stored);
    }

    /// <summary>Streng: Alles, was nicht genau passt, ist eine <see cref="JsonException"/>.</summary>
    internal static LocalText FromJson(JsonElement element) =>
        element.ValueKind == JsonValueKind.Object ? Read(element, 1) : throw new JsonException("Text ist kein Objekt.");

    internal void Write(Utf8JsonWriter writer, bool nested)
    {
        if (nested && Kind == LocalTextKind.Literal)
        {
            writer.WriteStringValue(Value);
            return;
        }

        if (nested && Kind == LocalTextKind.Number)
        {
            writer.WriteNumberValue(NumberValue);
            return;
        }

        writer.WriteStartObject();
        switch (Kind)
        {
            case LocalTextKind.Literal:
                writer.WriteString("t", Value);
                break;
            case LocalTextKind.Number:
                writer.WriteNumber("n", NumberValue);
                break;
            case LocalTextKind.Id:
                writer.WriteString("k", Value);
                if (Items.Count > 0)
                {
                    WriteItems(writer, "a");
                }

                break;
            default:
                WriteItems(writer, Kind == LocalTextKind.List ? "l" : "s");
                break;
        }

        writer.WriteEndObject();
    }

    public bool Equals(LocalText? other) =>
        other is not null && (ReferenceEquals(this, other)
            || (Kind == other.Kind && Value == other.Value && NumberValue == other.NumberValue && Items.SequenceEqual(other.Items)));

    public override bool Equals(object? obj) => Equals(obj as LocalText);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Kind);
        hash.Add(Value, StringComparer.Ordinal);
        hash.Add(NumberValue);
        foreach (var item in Items)
        {
            hash.Add(item);
        }

        return hash.ToHashCode();
    }

    public static bool operator ==(LocalText? left, LocalText? right) => left is null ? right is null : left.Equals(right);

    public static bool operator !=(LocalText? left, LocalText? right) => !(left == right);

    /// <summary>Nur für Fehlersuche und Testausgaben, nicht für die Anzeige.</summary>
    public override string ToString() => ToStorage();

    private void WriteItems(Utf8JsonWriter writer, string name)
    {
        writer.WriteStartArray(name);
        foreach (var item in Items)
        {
            item.Write(writer, nested: true);
        }

        writer.WriteEndArray();
    }

    private static LocalText Read(JsonElement element, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new JsonException("Der Text ist zu tief geschachtelt.");
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                return Literal(element.GetString()!);
            case JsonValueKind.Number when element.TryGetInt64(out var number):
                return Number(number);
            case JsonValueKind.Object:
                break;
            default:
                throw new JsonException("Unzulässiger Wert im Text.");
        }

        JsonProperty? first = null;
        JsonElement? arguments = null;
        foreach (var property in element.EnumerateObject())
        {
            if (property.Name == "a" && arguments is null)
            {
                arguments = property.Value;
            }
            else if (first is null && property.Name is "k" or "t" or "n" or "l" or "s")
            {
                first = property;
            }
            else
            {
                throw new JsonException("Unbekanntes oder doppeltes Feld im Text.");
            }
        }

        if (first is not { } main || (arguments is not null && main.Name != "k"))
        {
            throw new JsonException("Text ohne passende Art.");
        }

        var value = main.Value;
        return main.Name switch
        {
            "t" when value.ValueKind == JsonValueKind.String => Literal(value.GetString()!),
            "n" when value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) => Number(number),
            "k" when value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } id =>
                Of(id, arguments is { } list ? ReadItems(list, depth) : []),
            "l" => List(ReadItems(value, depth)),
            "s" => Sentences(ReadItems(value, depth)),
            _ => throw new JsonException("Unzulässiger Wert im Text."),
        };
    }

    private static LocalText[] ReadItems(JsonElement array, int depth) =>
        array.ValueKind == JsonValueKind.Array
            ? [.. array.EnumerateArray().Select(item => Read(item, depth + 1))]
            : throw new JsonException("Liste erwartet.");
}

/// <summary>Die strenge Form für die Pipe und das Schreiben.</summary>
public sealed class LocalTextJsonConverter : JsonConverter<LocalText>
{
    public override LocalText Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        LocalText.FromJson(JsonElement.ParseValue(ref reader));

    public override void Write(Utf8JsonWriter writer, LocalText value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(value);
        value.Write(writer, nested: false);
    }
}
