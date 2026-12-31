using System.Buffers.Binary;
using System.Text;

namespace OpenSentinel.Network.Capture;

/// <summary>
/// Unverschlüsselte Angaben eines ClientHello. <see cref="Version"/> ist die höchste angebotene, etwa 0x0304.
/// </summary>
public sealed record TlsClientHello(string? ServerName, string? Alpn, int Version);

public enum TlsReadResult
{
    /// <summary>Kein ClientHello oder fehlerhaft.</summary>
    Invalid,

    /// <summary>Bisher passend, aber noch unvollständig.</summary>
    Incomplete,

    Complete,
}

/// <summary>Liest ein ClientHello ab dem Anfang eines TLS-Datenstroms. Die Eingabe gilt als feindlich.</summary>
public static class TlsClientHelloReader
{
    /// <summary>Mehr wird für ein ClientHello nicht gesammelt.</summary>
    public const int MaxLength = 16 * 1024;

    private const int RecordHeader = 5;
    private const int HandshakeHeader = 4;
    private const int MaxTextLength = 255;

    public static bool LooksLikeHandshake(ReadOnlySpan<byte> data) => data.Length >= 2 && data[0] == 0x16 && data[1] == 0x03;

    public static TlsReadResult Read(ReadOnlySpan<byte> data, out TlsClientHello? hello)
    {
        hello = null;

        // Die Nachricht kann über mehrere TLS-Records verteilt sein.
        var handshake = new byte[Math.Min(data.Length, MaxLength)];
        var collected = 0;
        var position = 0;
        while (true)
        {
            if (collected >= HandshakeHeader)
            {
                var length = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3];
                if (handshake[0] != 1 || length > MaxLength - HandshakeHeader - RecordHeader)
                {
                    return TlsReadResult.Invalid;
                }

                if (collected >= HandshakeHeader + length)
                {
                    hello = Parse(handshake.AsSpan(HandshakeHeader, length));
                    return hello is null ? TlsReadResult.Invalid : TlsReadResult.Complete;
                }
            }

            var rest = data[position..];
            if ((rest.Length >= 1 && rest[0] != 0x16) || (rest.Length >= 2 && rest[1] != 0x03))
            {
                return TlsReadResult.Invalid;
            }

            if (rest.Length <= RecordHeader)
            {
                return data.Length < MaxLength ? TlsReadResult.Incomplete : TlsReadResult.Invalid;
            }

            int record = BinaryPrimitives.ReadUInt16BigEndian(rest[3..]);
            if (record == 0)
            {
                return TlsReadResult.Invalid;
            }

            var available = Math.Min(Math.Min(record, rest.Length - RecordHeader), handshake.Length - collected);
            rest.Slice(RecordHeader, available).CopyTo(handshake.AsSpan(collected));
            collected += available;
            // Nach einem unvollständigen Record ist nichts mehr übrig; die Prüfung oben entscheidet.
            position += RecordHeader + available;
        }
    }

    private static TlsClientHello? Parse(ReadOnlySpan<byte> body)
    {
        if (body.Length < 34)
        {
            return null;
        }

        int version = BinaryPrimitives.ReadUInt16BigEndian(body);
        var rest = body[34..];
        // Session-ID, Cipher-Suites, Kompressionsverfahren.
        if (!TryTake(ref rest, 1, out _) || !TryTake(ref rest, 2, out _) || !TryTake(ref rest, 1, out _))
        {
            return null;
        }

        if (rest.IsEmpty)
        {
            return new TlsClientHello(null, null, version);
        }

        if (!TryTake(ref rest, 2, out var extensions))
        {
            return null;
        }

        string? serverName = null;
        string? alpn = null;
        while (extensions.Length >= 4)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(extensions);
            extensions = extensions[2..];
            if (!TryTake(ref extensions, 2, out var content))
            {
                return null;
            }

            switch (type)
            {
                case 0:
                    serverName = ReadServerName(content);
                    break;
                case 16:
                    alpn = ReadAlpn(content);
                    break;
                case 43:
                    version = ReadHighestVersion(content, version);
                    break;
            }
        }

        return new TlsClientHello(serverName, alpn, version);
    }

    private static string? ReadServerName(ReadOnlySpan<byte> content)
    {
        if (!TryTake(ref content, 2, out var list) || list.IsEmpty || list[0] != 0)
        {
            return null;
        }

        list = list[1..];
        return TryTake(ref list, 2, out var name) ? Printable(name) : null;
    }

    private static string? ReadAlpn(ReadOnlySpan<byte> content)
    {
        if (!TryTake(ref content, 2, out var list))
        {
            return null;
        }

        var result = new StringBuilder();
        while (TryTake(ref list, 1, out var entry))
        {
            if (Printable(entry) is { } name && result.Length + name.Length < MaxTextLength)
            {
                result.Append(result.Length == 0 ? "" : ",").Append(name);
            }
        }

        return result.Length == 0 ? null : result.ToString();
    }

    private static int ReadHighestVersion(ReadOnlySpan<byte> content, int fallback)
    {
        if (!TryTake(ref content, 1, out var versions))
        {
            return fallback;
        }

        var highest = 0;
        for (var i = 0; i + 1 < versions.Length; i += 2)
        {
            int value = BinaryPrimitives.ReadUInt16BigEndian(versions[i..]);
            // Nur echte Versionen; Platzhalter (GREASE) wie 0x7a7a zählen nicht.
            if (value is >= 0x0300 and <= 0x03FF && value > highest)
            {
                highest = value;
            }
        }

        return highest == 0 ? fallback : highest;
    }

    private static string? Printable(ReadOnlySpan<byte> value) =>
        value.Length is > 0 and <= MaxTextLength && !value.ContainsAnyExceptInRange((byte)0x21, (byte)0x7E)
            ? Encoding.ASCII.GetString(value)
            : null;

    // Ein Feld mit vorangestellter Länge aus ein oder zwei Bytes.
    private static bool TryTake(ref ReadOnlySpan<byte> data, int prefix, out ReadOnlySpan<byte> field)
    {
        field = default;
        if (data.Length < prefix)
        {
            return false;
        }

        var length = prefix == 1 ? data[0] : BinaryPrimitives.ReadUInt16BigEndian(data);
        if (data.Length - prefix < length)
        {
            return false;
        }

        field = data.Slice(prefix, length);
        data = data[(prefix + length)..];
        return true;
    }
}
