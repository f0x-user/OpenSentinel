using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using OpenSentinel.Network.Capture;

namespace OpenSentinel.SecurityTests;

/// <summary>
/// Der Mitschnitt darf nur lesen. Geprüft wird, was OpenSentinel.Network aus SharpPcap und PacketDotNet
/// verwendet: keine Sendefunktionen, kein entfernter Mitschnitt, kein Bauen von Paketen. Aufrufe über
/// Reflection erfasst diese Prüfung nicht.
/// </summary>
public class PacketCaptureSecurityTests
{
    private static readonly string[] AllowedTypes =
    [
        "SharpPcap.DeviceConfiguration",
        "SharpPcap.DeviceModes",
        "SharpPcap.GetPacketStatus",
        "SharpPcap.ICaptureHeader",
        "SharpPcap.ICaptureStatistics",
        "SharpPcap.PacketCapture",
        "SharpPcap.PcapException",
        "SharpPcap.PosixTimeval",
        "SharpPcap.LibPcap.LibPcapLiveDevice",
        "SharpPcap.LibPcap.LibPcapLiveDeviceList",
        "SharpPcap.LibPcap.PcapAddress",
        "SharpPcap.LibPcap.PcapDevice",
        "SharpPcap.LibPcap.PcapHeader",
        "SharpPcap.LibPcap.Sockaddr",
        "PacketDotNet.LinkLayers",
    ];

    private static readonly string[] ForbiddenWords = ["Send", "Inject", "Transmit", "Remote", "Credential", "Auth", "Dump", "Write"];

    [Fact]
    public void Capture_uses_only_receiving_types_and_members()
    {
        var (types, members) = Read(typeof(PacketCapture).Assembly.Location);

        Assert.Contains("SharpPcap.LibPcap.LibPcapLiveDevice", types);
        Assert.Empty(types.Except(AllowedTypes));
        Assert.Contains(members, member => member.EndsWith(".GetNextPacket", StringComparison.Ordinal));
        Assert.DoesNotContain(members, IsForbidden);
    }

    [Theory]
    [InlineData("SharpPcap.LibPcap.LibPcapLiveDevice.SendPacket")]
    [InlineData("SharpPcap.LibPcap.SendQueue.Add")]
    [InlineData("SharpPcap.IInjectionDevice.SendPacket")]
    [InlineData("SharpPcap.DeviceConfiguration.set_Credentials")]
    [InlineData("SharpPcap.RemoteAuthentication.CreateAuth")]
    public void Check_detects_sending_and_remote_members(string member) => Assert.True(IsForbidden(member));

    private static bool IsForbidden(string member) =>
        ForbiddenWords.Any(word => member.Contains(word, StringComparison.OrdinalIgnoreCase));

    private static (List<string> Types, List<string> Members) Read(string file)
    {
        using var pe = new PEReader(File.OpenRead(file));
        var metadata = pe.GetMetadataReader();
        var types = new Dictionary<EntityHandle, string>();
        foreach (var handle in metadata.TypeReferences)
        {
            var type = metadata.GetTypeReference(handle);
            if (type.ResolutionScope.Kind == HandleKind.AssemblyReference
                && metadata.GetString(metadata.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope).Name)
                    is "SharpPcap" or "PacketDotNet")
            {
                types[handle] = $"{metadata.GetString(type.Namespace)}.{metadata.GetString(type.Name)}";
            }
        }

        var members = metadata.MemberReferences
            .Select(metadata.GetMemberReference)
            .Where(member => types.ContainsKey(member.Parent))
            .Select(member => $"{types[member.Parent]}.{metadata.GetString(member.Name)}")
            .ToList();
        return (types.Values.ToList(), members);
    }
}
