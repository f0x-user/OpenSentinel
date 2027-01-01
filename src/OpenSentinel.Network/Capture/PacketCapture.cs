using System.Net;
using System.Runtime.CompilerServices;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Text;
using SharpPcap;
using SharpPcap.LibPcap;

namespace OpenSentinel.Network.Capture;

public enum CaptureStart
{
    Started,
    NpcapMissing,
    NoAdapter,
}

/// <summary>Stände seit dem Start.</summary>
public readonly record struct CaptureCounters(long Dropped, long ReadErrors, long Suppressed);

/// <summary>
/// Mitschnitt mit Npcap. Es wird nur gelesen: kein Senden, kein entfernter Mitschnitt, kein Promiscuous-Modus.
/// Alle Methoden mit SharpPcap-Typen sind getrennt und werden nicht eingebettet, damit sie erst nach dem
/// sicheren Laden von wpcap.dll übersetzt werden. Start, Refresh und Dispose nur aus einem Thread aufrufen.
/// </summary>
/// <param name="onPacket">Wird aus den Lesethreads aufgerufen.</param>
/// <param name="adapters">Namen der Adapter; ohne Angabe alle außer Loopback.</param>
public sealed class PacketCapture(
    Action<PacketRecord> onPacket,
    IReadOnlyCollection<string>? adapters = null,
    string? npcapDirectory = null) : IDisposable
{
    public const string LoopbackAdapter = @"\Device\NPF_Loopback";

    private const int SnapshotLength = 2048;
    private const int KernelBufferBytes = 16 * 1024 * 1024;
    private const int ReadTimeoutMilliseconds = 500;

    private readonly PacketPipeline _pipeline = new(onPacket);
    private readonly Dictionary<string, AdapterReader> _readers = [];
    private readonly List<LocalText> _openFailures = [];
    private LocalText? _lost;

    public int AdapterCount => _readers.Count;

    /// <summary>Adapter, die beim letzten Öffnen scheiterten, mit Grund.</summary>
    public IReadOnlyList<LocalText> OpenFailures => _openFailures;

    /// <summary>Grund, wenn ein geöffneter Adapter ausgefallen ist; dann muss neu gestartet werden.</summary>
    public LocalText? Failure => _lost
        ?? (_readers.Values.Select(reader => reader.Failure).FirstOrDefault(reason => reason is not null) is { } reason
            ? LocalText.Literal(reason)
            : null);

    public CaptureStart Start()
    {
        if (!NpcapLibrary.TryLoad(npcapDirectory ?? NpcapLibrary.DefaultDirectory))
        {
            return CaptureStart.NpcapMissing;
        }

        OpenAdapters();
        return _readers.Count > 0 ? CaptureStart.Started : CaptureStart.NoAdapter;
    }

    /// <summary>Öffnet neu hinzugekommene Adapter und übernimmt geänderte Adressen.</summary>
    public void Refresh()
    {
        if (_readers.Count > 0)
        {
            OpenAdapters();
        }
    }

    public IReadOnlyList<PacketFlow> TakeFlows() => _pipeline.TakeFlows();

    public CaptureCounters ReadCounters() => new(
        _readers.Values.Sum(reader => reader.Dropped),
        _pipeline.Errors,
        _pipeline.Suppressed);

    /// <summary>Beendet die Lesethreads. Zähler und Flüsse bleiben danach lesbar.</summary>
    public void Stop()
    {
        foreach (var reader in _readers.Values)
        {
            reader.RequestStop();
        }

        foreach (var reader in _readers.Values)
        {
            reader.Join();
        }
    }

    public void Dispose() => Stop();

    internal static bool Selects(string name, bool isLoopback, IReadOnlyCollection<string>? adapters) =>
        adapters is null ? !isLoopback && name != LoopbackAdapter : adapters.Contains(name);

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static DeviceConfiguration Configuration() => new()
    {
        // Ausdrücklich kein Promiscuous-Modus: nur eigener Verkehr.
        Mode = DeviceModes.None,
        Snaplen = SnapshotLength,
        ReadTimeout = ReadTimeoutMilliseconds,
        KernelBufferSize = KernelBufferBytes,
    };

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void OpenAdapters()
    {
        _openFailures.Clear();
        var present = new HashSet<string>();
        foreach (var device in LibPcapLiveDeviceList.New())
        {
            var name = device.Name;
            if (!Selects(name, device.Loopback, adapters))
            {
                continue;
            }

            present.Add(name);
            if (_readers.TryGetValue(name, out var known))
            {
                known.LocalAddresses = AddressesOf(device);
                continue;
            }

            try
            {
                _readers[name] = AdapterReader.Open(device, Configuration(), AddressesOf(device), _pipeline);
            }
            // Ein Adapter, der sich nicht öffnen lässt, darf die anderen nicht verhindern.
            catch (Exception exception)
            {
                var reason = exception is UnsupportedLinkTypeException unsupported
                    ? LocalText.Of("gap.linkType", LocalText.Literal($"{unsupported.LinkType}"))
                    : LocalText.Literal(exception.Message);
                _openFailures.Add(LocalText.Of("gap.adapter", LocalText.Literal(device.Description ?? name), reason));
                device.Dispose();
            }
        }

        if (_readers.Keys.Any(name => !present.Contains(name)))
        {
            _lost = LocalText.Of("gap.adapterGone");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static HashSet<IPAddress> AddressesOf(LibPcapLiveDevice device) => device.Addresses
        .Select(address => address.Addr?.ipAddress)
        .OfType<IPAddress>()
        .Select(PacketDecoder.Normalize)
        .ToHashSet();
}
