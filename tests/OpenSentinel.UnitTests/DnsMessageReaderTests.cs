using OpenSentinel.Network.Capture;
using static OpenSentinel.UnitTests.PacketBytes;

namespace OpenSentinel.UnitTests;

public class DnsMessageReaderTests
{
    private static byte[] Header => [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    [Fact]
    public void First_question_is_read()
    {
        Assert.True(DnsMessageReader.TryRead(Dns("www.a.example", 28, response: true), out var question));
        Assert.Equal(new DnsQuestion("www.a.example", 28, true), question);
    }

    [Theory]
    // Zeiger auf sich selbst.
    [InlineData(new byte[] { 0xC0, 12, 0, 1, 0, 1 })]
    // Zeiger nach vorn.
    [InlineData(new byte[] { 0xC0, 14, 1, (byte)'a', 0, 0, 1, 0, 1 })]
    // Schleife: ein Teil und dann zurück auf seinen Anfang.
    [InlineData(new byte[] { 1, (byte)'a', 0xC0, 12, 0, 1, 0, 1 })]
    // Unbekannte Art, fehlendes Ende, fehlender Typ.
    [InlineData(new byte[] { 0x40, 0, 0, 1, 0, 1 })]
    [InlineData(new byte[] { 3, (byte)'a', (byte)'b' })]
    [InlineData(new byte[] { 1, (byte)'a', 0, 0 })]
    public void Broken_names_are_rejected(byte[] rest) => Assert.False(DnsMessageReader.TryRead([.. Header, .. rest], out _));

    [Fact]
    public void Backward_pointer_is_followed()
    {
        // Der Name beginnt bei 12 und zeigt auf zwei Null-Bytes der Kopfdaten: die leere Wurzel.
        Assert.True(DnsMessageReader.TryRead([.. Header, 1, (byte)'a', 0xC0, 10, 0, 1, 0, 1], out var question));
        Assert.Equal("a", question.Name);
    }

    [Fact]
    public void Name_is_limited_to_255_characters()
    {
        var longName = string.Join('.', Enumerable.Repeat(new string('a', 63), 4));
        Assert.True(DnsMessageReader.TryRead(Dns(longName, 1), out var question));
        Assert.Equal(255, question.Name.Length);

        Assert.False(DnsMessageReader.TryRead(Dns(longName + ".b", 1), out _));
    }

    [Fact]
    public void Control_characters_are_replaced()
    {
        Assert.True(DnsMessageReader.TryRead(Dns("a\r\nb c", 1), out var question));
        Assert.Equal("a??b?c", question.Name);
    }

    [Fact]
    public void Message_without_question_is_rejected()
    {
        Assert.False(DnsMessageReader.TryRead(new byte[12], out _));
        Assert.False(DnsMessageReader.TryRead(new byte[5], out _));
    }
}
