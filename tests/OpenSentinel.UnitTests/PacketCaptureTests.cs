using OpenSentinel.Network.Capture;
using PacketDotNet;
using SharpPcap;
using PacketCapture = OpenSentinel.Network.Capture.PacketCapture;

namespace OpenSentinel.UnitTests;

public sealed class PacketCaptureTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Missing_npcap_is_reported_without_an_exception()
    {
        using var capture = new PacketCapture(_ => { }, npcapDirectory: _temp.Path);

        Assert.Equal(CaptureStart.NpcapMissing, capture.Start());

        capture.Refresh();
        capture.Stop();
        Assert.Equal((0, (OpenSentinel.Core.Text.LocalText?)null), (capture.AdapterCount, capture.Failure));
        Assert.Empty(capture.TakeFlows());
        Assert.Equal(default, capture.ReadCounters());
    }

    [Fact]
    public void Broken_or_relative_library_is_not_loaded()
    {
        File.WriteAllText(Path.Combine(_temp.Path, "wpcap.dll"), "keine DLL");

        Assert.False(NpcapLibrary.TryLoad(_temp.Path));
        Assert.False(NpcapLibrary.TryLoad("Npcap"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "Npcap"), NpcapLibrary.DefaultDirectory);
    }

    [Fact]
    public void Adapters_are_opened_without_promiscuous_mode_and_with_limits()
    {
        var configuration = PacketCapture.Configuration();

        Assert.Equal(DeviceModes.None, configuration.Mode);
        Assert.Equal((2048, 500, 16 * 1024 * 1024), (configuration.Snaplen, configuration.ReadTimeout, configuration.KernelBufferSize));
        Assert.Null(configuration.Credentials);
    }

    [Fact]
    public void Loopback_is_only_captured_when_asked_for()
    {
        Assert.True(PacketCapture.Selects(@"\Device\NPF_{1}", false, null));
        Assert.False(PacketCapture.Selects(PacketCapture.LoopbackAdapter, false, null));
        Assert.False(PacketCapture.Selects(@"\Device\NPF_{1}", true, null));
        Assert.True(PacketCapture.Selects(PacketCapture.LoopbackAdapter, true, [PacketCapture.LoopbackAdapter]));
        Assert.False(PacketCapture.Selects(@"\Device\NPF_{1}", false, [PacketCapture.LoopbackAdapter]));
    }

    [Theory]
    [InlineData(LinkLayers.Ethernet, LinkType.Ethernet)]
    [InlineData(LinkLayers.Null, LinkType.Null)]
    [InlineData(LinkLayers.Raw, LinkType.RawIp)]
    [InlineData(LinkLayers.RawLegacy, LinkType.RawIp)]
    [InlineData(LinkLayers.Ieee80211, null)]
    public void Link_types_are_mapped(LinkLayers layer, LinkType? expected) => Assert.Equal(expected, AdapterReader.Map(layer));
}
