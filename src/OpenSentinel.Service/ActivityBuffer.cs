using System.Collections.Concurrent;
using System.Threading.Channels;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.FileSystem;
using OpenSentinel.Network;
using OpenSentinel.RegistryMonitoring;

namespace OpenSentinel.Service;

/// <summary>Eine vom Benutzer bestätigte Warnung; <see cref="Result"/> ist wahr, sobald sie gespeichert ist.</summary>
internal sealed record Acknowledgement(Guid Id, RiskLevel Seen, TaskCompletionSource<bool> Result);

/// <summary>Übergabe von der Datei-, Registry-, Netzwerk-, Modul- und WMI-Überwachung und vom Paketmitschnitt an die Verarbeitungsschleife.</summary>
internal sealed class ActivityBuffer
{
    private const int Capacity = 300_000;

    /// <summary>
    /// Darüber wartet die Verarbeitung nicht mehr auf verspätete Prozessstarts. Sonst begrenzte allein die Wartezeit
    /// den Durchsatz: Was in 3 s anfällt, passte bei sehr hoher Last nicht mehr in den Puffer.
    /// </summary>
    public const int HighWater = 200_000;

    private bool _storageFailed;

    public Channel<FileAccessRecord> Files { get; } = Channel.CreateBounded<FileAccessRecord>(Capacity);

    public Channel<RegistryAccessRecord> Registry { get; } = Channel.CreateBounded<RegistryAccessRecord>(Capacity);

    public Channel<NetworkConnection> Connections { get; } = Channel.CreateBounded<NetworkConnection>(Capacity);

    public Channel<DnsRecord> Dns { get; } = Channel.CreateBounded<DnsRecord>(Capacity);

    public Channel<PacketRecord> Packets { get; } = Channel.CreateBounded<PacketRecord>(Capacity);

    public Channel<PacketFlow> PacketFlows { get; } = Channel.CreateBounded<PacketFlow>(Capacity);

    public Channel<ModuleLoad> Modules { get; } = Channel.CreateBounded<ModuleLoad>(Capacity);

    public Channel<WmiAccess> Wmi { get; } = Channel.CreateBounded<WmiAccess>(Capacity);

    public Channel<MonitoringGap> Gaps { get; } = Channel.CreateUnbounded<MonitoringGap>();

    /// <summary>Bestätigungen der Oberfläche; geschrieben wird nur in der Verarbeitungsschleife.</summary>
    public Channel<Acknowledgement> Acknowledgements { get; } = Channel.CreateBounded<Acknowledgement>(100);

    /// <summary>Ob die Sitzung einer eingeschalteten Überwachung gerade läuft. Ausgeschaltete fehlen.</summary>
    public ConcurrentDictionary<GapSource, bool> Running { get; } = [];

    /// <summary>Ob der Speicher gerade nicht verfügbar ist und deshalb nicht überwacht wird.</summary>
    public bool StorageFailed
    {
        get => Volatile.Read(ref _storageFailed);
        set => Volatile.Write(ref _storageFailed, value);
    }

    /// <summary>Wahr, sobald gespeichert werden kann; falsch, wenn nicht überwacht wird.</summary>
    public TaskCompletionSource<bool> Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}
