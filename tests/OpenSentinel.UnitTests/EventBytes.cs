using System.Text;

namespace OpenSentinel.UnitTests;

/// <summary>Baut künstliche Nutzdaten in der Reihenfolge des Layouts.</summary>
internal sealed class EventBytes
{
    private readonly List<byte> _data = [];

    public EventBytes U32(params uint[] values)
    {
        foreach (var value in values)
        {
            _data.AddRange(BitConverter.GetBytes(value));
        }

        return this;
    }

    public EventBytes U64(params ulong[] values)
    {
        foreach (var value in values)
        {
            _data.AddRange(BitConverter.GetBytes(value));
        }

        return this;
    }

    public EventBytes Bytes(params byte[] values)
    {
        _data.AddRange(values);
        return this;
    }

    public EventBytes Text(string value)
    {
        _data.AddRange(Encoding.Unicode.GetBytes(value + "\0"));
        return this;
    }

    public byte[] ToArray() => [.. _data];
}
