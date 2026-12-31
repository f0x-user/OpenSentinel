using OpenSentinel.Network.Capture;
using static OpenSentinel.UnitTests.PacketBytes;

namespace OpenSentinel.UnitTests;

public class TlsClientHelloTests
{
    private static readonly DateTime Now = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly TcpFlowKey Key = new("192.168.1.2", 50_000, "93.184.216.34", 443);

    [Fact]
    public void Server_name_protocols_and_highest_version_are_read()
    {
        var bytes = ClientHello("a.example", ["h2", "http/1.1"], [0x7a7a, 0x0303, 0x0304]);

        Assert.Equal(TlsReadResult.Complete, TlsClientHelloReader.Read(bytes, out var hello));

        Assert.Equal(new TlsClientHello("a.example", "h2,http/1.1", 0x0304), hello);
    }

    [Fact]
    public void Without_extensions_for_name_and_version_the_legacy_version_counts()
    {
        Assert.Equal(TlsReadResult.Complete, TlsClientHelloReader.Read(ClientHello(null), out var hello));

        Assert.Equal(new TlsClientHello(null, null, 0x0303), hello);
    }

    [Theory]
    [InlineData("a.example\r\nX")]
    [InlineData("a b")]
    [InlineData("bücher.example")]
    public void Server_name_must_be_printable_ascii(string name)
    {
        TlsClientHelloReader.Read(ClientHello(name, ["h2"]), out var hello);

        Assert.Null(hello!.ServerName);
        Assert.Equal("h2", hello.Alpn);
    }

    [Fact]
    public void Server_name_is_limited_to_255_characters()
    {
        TlsClientHelloReader.Read(ClientHello(new string('a', 255)), out var fits);
        TlsClientHelloReader.Read(ClientHello(new string('a', 256)), out var tooLong);

        Assert.Equal(255, fits!.ServerName!.Length);
        Assert.Null(tooLong!.ServerName);
    }

    [Fact]
    public void Hello_split_over_two_tls_records_is_read()
    {
        var bytes = Records(Handshake("a.example", padding: 100), size: 60);

        Assert.Equal(TlsReadResult.Complete, TlsClientHelloReader.Read(bytes, out var hello));
        Assert.Equal("a.example", hello!.ServerName);
    }

    [Fact]
    public void Every_truncation_is_incomplete_and_never_throws()
    {
        var bytes = Records(Handshake("a.example", ["h2"], [0x0304]), size: 50);

        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.NotEqual(TlsReadResult.Complete, TlsClientHelloReader.Read(bytes.AsSpan(0, length), out _));
        }
    }

    [Fact]
    public void Random_damage_never_throws()
    {
        var random = new Random(1);
        var original = ClientHello("a.example", ["h2"], [0x0304]);
        for (var i = 0; i < 10_000; i++)
        {
            var bytes = original.ToArray();
            for (var change = 0; change < 1 + (i % 5); change++)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            var exception = Record.Exception(() => TlsClientHelloReader.Read(bytes.AsSpan(0, random.Next(bytes.Length + 1)), out _));
            Assert.Null(exception);
        }
    }

    [Fact]
    public void Other_handshakes_and_data_are_invalid()
    {
        var serverHello = Handshake("a.example");
        serverHello[0] = 2;

        Assert.Equal(TlsReadResult.Invalid, TlsClientHelloReader.Read(Records(serverHello), out _));
        Assert.Equal(TlsReadResult.Invalid, TlsClientHelloReader.Read("GET / HTTP/1.1"u8, out _));
        Assert.Equal(TlsReadResult.Invalid, TlsClientHelloReader.Read([0x16, 3, 1, 0, 0, 0], out _));
    }

    [Fact]
    public void Hello_in_one_segment_is_returned_directly()
    {
        var assembler = new TlsClientHelloAssembler();

        var hello = assembler.Add(Key, 1, ClientHello("a.example"), Now);

        Assert.Equal("a.example", hello!.ServerName);
        Assert.Equal(0, assembler.Count);
    }

    [Fact]
    public void Hello_in_two_segments_is_assembled_despite_a_repeat()
    {
        var assembler = new TlsClientHelloAssembler();
        var bytes = ClientHello("a.example", padding: 1800);
        var sequence = uint.MaxValue - 100;

        Assert.Null(assembler.Add(Key, sequence, bytes.AsSpan(0, 1400), Now));
        Assert.Null(assembler.Add(Key, sequence, bytes.AsSpan(0, 1400), Now));
        var hello = assembler.Add(Key, unchecked(sequence + 1400), bytes.AsSpan(1400), Now);

        Assert.Equal("a.example", hello!.ServerName);
        Assert.Equal(0, assembler.Count);
    }

    [Fact]
    public void Gap_in_the_sequence_discards_the_hello()
    {
        var assembler = new TlsClientHelloAssembler();
        var bytes = ClientHello("a.example", padding: 1800);

        assembler.Add(Key, 1, bytes.AsSpan(0, 500), Now);
        Assert.Null(assembler.Add(Key, 502, bytes.AsSpan(500), Now));

        Assert.Equal(0, assembler.Count);
        Assert.Null(assembler.Add(Key, 501, bytes.AsSpan(500), Now));
    }

    [Fact]
    public void Oversized_hello_is_discarded()
    {
        var assembler = new TlsClientHelloAssembler();
        var bytes = Records(Handshake("a.example", padding: 17_000));

        Assert.Null(assembler.Add(Key, 1, bytes.AsSpan(0, 1000), Now));
        Assert.Equal(0, assembler.Count);
        // Auch wenn die Länge erst beim Sammeln über die Grenze wächst.
        var fitting = ClientHello("a.example", padding: 16_000);
        assembler.Add(Key, 1, fitting.AsSpan(0, 1000), Now);
        Assert.Equal(1, assembler.Count);
        Assert.Null(assembler.Add(Key, 1001, new byte[TlsClientHelloReader.MaxLength], Now));
        Assert.Equal(0, assembler.Count);
    }

    [Fact]
    public void Late_segment_after_ten_seconds_is_not_joined()
    {
        var assembler = new TlsClientHelloAssembler();
        var bytes = ClientHello("a.example", padding: 1800);
        assembler.Add(Key, 1, bytes.AsSpan(0, 1000), Now);

        Assert.Null(assembler.Add(Key, 1001, bytes.AsSpan(1000), Now.AddSeconds(11)));

        Assert.Equal(0, assembler.Count);
    }

    [Fact]
    public void Number_of_connections_is_limited()
    {
        var assembler = new TlsClientHelloAssembler(maxConnections: 2);
        var bytes = ClientHello("a.example", padding: 1800);

        for (var port = 1; port <= 5; port++)
        {
            assembler.Add(Key with { SourcePort = port }, 1, bytes.AsSpan(0, 1000), Now);
        }

        Assert.Equal(2, assembler.Count);
        Assert.Null(assembler.Add(Key with { SourcePort = 1 }, 1001, bytes.AsSpan(1000), Now));
        Assert.NotNull(assembler.Add(Key with { SourcePort = 5 }, 1001, bytes.AsSpan(1000), Now));
    }
}
