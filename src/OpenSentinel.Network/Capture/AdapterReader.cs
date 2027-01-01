using System.Net;
using System.Runtime.CompilerServices;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace OpenSentinel.Network.Capture;

/// <summary>Liest einen geöffneten Adapter in einem eigenen Thread; nur dieser Thread benutzt ihn.</summary>
internal sealed class AdapterReader
{
    private const string FilterExpression = "ip or ip6";
    private static readonly TimeSpan StatisticsInterval = TimeSpan.FromSeconds(1);

    private readonly LibPcapLiveDevice _device;
    private readonly LinkType _linkType;
    private readonly PacketPipeline _pipeline;
    private readonly Thread _thread;
    private volatile bool _stop;
    private volatile string? _failure;
    private volatile IReadOnlySet<IPAddress> _localAddresses;
    private long _dropped;

    private AdapterReader(LibPcapLiveDevice device, LinkType linkType, IReadOnlySet<IPAddress> localAddresses, PacketPipeline pipeline)
    {
        _device = device;
        _linkType = linkType;
        _localAddresses = localAddresses;
        _pipeline = pipeline;
        _thread = new Thread(Run) { IsBackground = true, Name = "OpenSentinel Mitschnitt" };
    }

    public IReadOnlySet<IPAddress> LocalAddresses
    {
        set => _localAddresses = value;
    }

    public string? Failure => _failure;

    /// <summary>Von Npcap oder dem Adapter verworfene Pakete seit dem Öffnen.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static AdapterReader Open(
        LibPcapLiveDevice device, DeviceConfiguration configuration, IReadOnlySet<IPAddress> localAddresses, PacketPipeline pipeline)
    {
        device.Open(configuration);
        var linkType = Map(device.LinkType)
            ?? throw new UnsupportedLinkTypeException((int)device.LinkType);
        device.Filter = FilterExpression;
        var reader = new AdapterReader(device, linkType, localAddresses, pipeline);
        reader._thread.Start();
        return reader;
    }

    public void RequestStop() => _stop = true;

    public void Join() => _thread.Join();

    internal static LinkType? Map(LinkLayers linkLayer) => linkLayer switch
    {
        LinkLayers.Ethernet => LinkType.Ethernet,
        LinkLayers.Null => LinkType.Null,
        LinkLayers.Raw or LinkLayers.RawLegacy or LinkLayers.IPv4 or LinkLayers.IPv6 => LinkType.RawIp,
        _ => null,
    };

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Run()
    {
        try
        {
            var nextStatistics = DateTime.UtcNow + StatisticsInterval;
            while (!_stop)
            {
                var status = _device.GetNextPacket(out var capture);
                if (status == GetPacketStatus.PacketRead)
                {
                    var header = (PcapHeader)capture.Header;
                    _pipeline.Process(
                        capture.Data,
                        (int)Math.Min(header.PacketLength, int.MaxValue),
                        _linkType,
                        DateTime.SpecifyKind(header.Timeval.Date, DateTimeKind.Utc),
                        _localAddresses);
                }
                else if (status == GetPacketStatus.Error)
                {
                    _failure = $"Lesefehler eines Adapters: {_device.LastError}";
                    break;
                }

                if (DateTime.UtcNow >= nextStatistics)
                {
                    ReadStatistics();
                    nextStatistics = DateTime.UtcNow + StatisticsInterval;
                }
            }

            ReadStatistics();
        }
        // Eine Ausnahme in diesem Thread würde sonst den Dienst beenden.
        catch (Exception exception)
        {
            _failure = $"Lesefehler eines Adapters: {exception.Message}";
        }
        finally
        {
            _device.Dispose();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReadStatistics()
    {
        try
        {
            var statistics = _device.Statistics;
            Interlocked.Exchange(ref _dropped, (long)statistics.DroppedPackets + statistics.InterfaceDroppedPackets);
        }
        // Nach dem Ausfall eines Adapters liefert Npcap keine Statistik mehr; der letzte Stand bleibt.
        catch (PcapException)
        {
        }
    }
}

/// <summary>Ein Adapter mit einer Art von Rahmen, die nicht ausgewertet wird.</summary>
internal sealed class UnsupportedLinkTypeException(int linkType) : NotSupportedException($"Link-Typ {linkType}")
{
    public int LinkType { get; } = linkType;
}
