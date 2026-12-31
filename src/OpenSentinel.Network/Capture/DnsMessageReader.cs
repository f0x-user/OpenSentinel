using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;

namespace OpenSentinel.Network.Capture;

/// <summary>Erste Frage einer DNS-Nachricht.</summary>
public sealed record DnsQuestion(string Name, int Type, bool IsResponse);

/// <summary>Liest aus einer DNS-Nachricht nur die erste Frage. Die Eingabe gilt als feindlich.</summary>
public static class DnsMessageReader
{
    private const int HeaderLength = 12;
    private const int MaxNameLength = 255;
    private const int MaxJumps = 16;

    public static bool TryRead(ReadOnlySpan<byte> message, [NotNullWhen(true)] out DnsQuestion? question)
    {
        question = null;
        if (message.Length < HeaderLength || BinaryPrimitives.ReadUInt16BigEndian(message[4..]) == 0)
        {
            return false;
        }

        Span<char> name = stackalloc char[MaxNameLength];
        var length = 0;
        var position = HeaderLength;
        var end = -1;
        var jumps = 0;
        while (true)
        {
            if (position >= message.Length)
            {
                return false;
            }

            var label = message[position];
            if (label == 0)
            {
                break;
            }

            if ((label & 0xC0) == 0xC0)
            {
                if (position + 1 >= message.Length)
                {
                    return false;
                }

                var target = ((label & 0x3F) << 8) | message[position + 1];
                // Nur rückwärts und begrenzt oft, sonst droht eine Endlosschleife.
                if (target >= position || ++jumps > MaxJumps)
                {
                    return false;
                }

                end = end < 0 ? position + 2 : end;
                position = target;
                continue;
            }

            var separator = length == 0 ? 0 : 1;
            if ((label & 0xC0) != 0 || position + 1 + label > message.Length || length + separator + label > MaxNameLength)
            {
                return false;
            }

            if (separator == 1)
            {
                name[length++] = '.';
            }

            foreach (var value in message.Slice(position + 1, label))
            {
                // Steuerzeichen und Punkte innerhalb eines Teils würden den Namen verfälschen.
                name[length++] = value is > 0x20 and < 0x7F and not (byte)'.' ? (char)value : '?';
            }

            position += 1 + label;
        }

        end = end < 0 ? position + 1 : end;
        if (end + 4 > message.Length)
        {
            return false;
        }

        question = new DnsQuestion(
            length == 0 ? "." : new string(name[..length]),
            BinaryPrimitives.ReadUInt16BigEndian(message[end..]),
            (message[2] & 0x80) != 0);
        return true;
    }
}
