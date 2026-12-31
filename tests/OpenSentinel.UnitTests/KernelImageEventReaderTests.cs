using OpenSentinel.Core.Activity;
using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class KernelImageEventReaderTests
{
    private const string Path = @"\Device\HarddiskVolume3\Users\a\version.dll";
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private static byte[] Build() => new EventBytes()
        .U64(0x7ff0_0000_0000, 0x1000)
        .U32(4321, 5, 6)
        .U64(0x1800_0000)
        .Text(Path)
        .ToArray();

    [Fact]
    public void Process_id_and_path_are_read_from_the_payload()
    {
        Assert.True(KernelImageEventReader.TryRead(Build(), 0, Time, out var module));

        Assert.Equal(new ModuleLoad(4321, Time, Path), module);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(19)]
    [InlineData(35)]
    [InlineData(36)]
    [InlineData(40)]
    public void Short_or_unterminated_data_is_rejected(int length) =>
        Assert.False(KernelImageEventReader.TryRead(Build().AsSpan(0, length), 0, Time, out _));

    [Fact]
    public void Unknown_version_is_rejected() => Assert.False(KernelImageEventReader.TryRead(Build(), 1, Time, out _));
}
