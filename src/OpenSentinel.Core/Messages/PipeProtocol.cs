using System.Buffers.Binary;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace OpenSentinel.Core.Messages;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true,
    AllowDuplicateProperties = false,
    MaxDepth = 16)]
[JsonSerializable(typeof(PipeRequest))]
[JsonSerializable(typeof(PipeResponse))]
internal sealed partial class PipeJson : JsonSerializerContext;

/// <summary>
/// Nachrichten zwischen Dienst und Oberfläche: 4 Byte Länge (little endian) und JSON in UTF-8. Alles, was nicht
/// genau passt, ist eine <see cref="InvalidDataException"/>; die Verbindung ist danach zu schließen.
/// </summary>
public static class PipeProtocol
{
    /// <summary>Unter diesem Präfix können nur Administratoren und SYSTEM eine Pipe anlegen.</summary>
    public const string PipeName = @"ProtectedPrefix\Administrators\OpenSentinel";

    public const int Version = 1;
    public const int MaxRequestBytes = 16 * 1024;
    public const int MaxResponseBytes = 8 * 1024 * 1024;
    private const int HeaderBytes = 4;

    // Ohne Maskierung der Umlaute; das JSON wird nie in HTML eingebettet.
    private static readonly PipeJson Json =
        new(new JsonSerializerOptions(PipeJson.Default.Options) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    /// <summary>Der Inhalt der nächsten Nachricht oder <see langword="null"/>, wenn die Gegenseite geschlossen hat.</summary>
    public static async Task<byte[]?> ReadFrameAsync(Stream stream, int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[HeaderBytes];
        var read = await stream.ReadAtLeastAsync(header, HeaderBytes, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            return null;
        }

        var length = read == HeaderBytes ? BinaryPrimitives.ReadInt32LittleEndian(header) : 0;
        if (length <= 0 || length > maxBytes)
        {
            throw new InvalidDataException("Ungültige Nachrichtenlänge.");
        }

        var content = new byte[length];
        if (await stream.ReadAtLeastAsync(content, length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false) < length)
        {
            throw new InvalidDataException("Unvollständige Nachricht.");
        }

        return content;
    }

    public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> frame, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static PipeRequest ParseRequest(ReadOnlySpan<byte> content)
    {
        var request = Parse(content, Json.PipeRequest);
        return request.IsValid ? request : throw new InvalidDataException("Anfrage mit unzulässigen Werten.");
    }

    public static PipeResponse ParseResponse(ReadOnlySpan<byte> content) => Parse(content, Json.PipeResponse);

    /// <summary>Vollständige Nachricht mit Längenangabe.</summary>
    public static byte[] ToFrame(PipeRequest request) => Frame(request, Json.PipeRequest);

    /// <summary>Vollständige Nachricht mit Längenangabe; zu große Antworten werden zu <see cref="PipeError.TooLarge"/>.</summary>
    public static byte[] ToFrame(PipeResponse response)
    {
        var frame = Frame(response, Json.PipeResponse);
        return frame.Length - HeaderBytes <= MaxResponseBytes ? frame : Frame(new ErrorResponse(PipeError.TooLarge), Json.PipeResponse);
    }

    private static T Parse<T>(ReadOnlySpan<byte> content, JsonTypeInfo<T> type)
        where T : class
    {
        try
        {
            return JsonSerializer.Deserialize(content, type) ?? throw new InvalidDataException("Leere Nachricht.");
        }
        // NotSupportedException: Die Art der Nachricht fehlt.
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            throw new InvalidDataException("Unverständliche Nachricht.", exception);
        }
    }

    private static byte[] Frame<T>(T message, JsonTypeInfo<T> type)
    {
        using var stream = new MemoryStream();
        stream.Write(stackalloc byte[HeaderBytes]);
        JsonSerializer.Serialize(stream, message, type);
        var frame = stream.ToArray();
        BinaryPrimitives.WriteInt32LittleEndian(frame, frame.Length - HeaderBytes);
        return frame;
    }
}
