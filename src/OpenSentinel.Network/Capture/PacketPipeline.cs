using System.Net;
using OpenSentinel.Core.Activity;

namespace OpenSentinel.Network.Capture;

/// <summary>
/// Macht aus Rohdaten Paketsätze und Flüsse. Flüsse zählen jedes Paket; einzeln weitergegeben werden
/// höchstens <see cref="MaxPacketsPerSecond"/> je Sekunde. Pakete mit DNS- oder TLS-Namen haben eine eigene
/// Grenze gleicher Höhe, damit eine Paketflut sie nicht verdeckt. Threadsicher, denn jeder Adapter liest für sich.
/// </summary>
public sealed class PacketPipeline(Action<PacketRecord> onPacket, int maxFlows = 20_000)
{
    public const int MaxPacketsPerSecond = 2000;

    private const int MaxInfoLength = 512;
    private const int Tcp = 6;

    private readonly Lock _gate = new();
    private readonly TlsClientHelloAssembler _assembler = new();
    private readonly Dictionary<FlowKey, Totals> _flows = [];
    private long _second;
    private int _inSecond;
    private int _namedInSecond;
    private long _suppressed;
    private long _errors;

    /// <summary>Wegen der Obergrenze nicht einzeln weitergegebene Pakete seit dem Start.</summary>
    public long Suppressed => Interlocked.Read(ref _suppressed);

    /// <summary>Pakete, deren Zerlegen mit einer Ausnahme scheiterte.</summary>
    public long Errors => Interlocked.Read(ref _errors);

    public void Process(
        ReadOnlySpan<byte> data, int wireLength, LinkType linkType, DateTime timeUtc, IReadOnlySet<IPAddress> localAddresses)
    {
        try
        {
            if (PacketDecoder.Decode(data, wireLength, linkType, timeUtc, localAddresses) is not { } packet)
            {
                return;
            }

            lock (_gate)
            {
                var record = packet.Record;
                TlsClientHello? hello = null;
                if (record.Protocol == Tcp && packet.PayloadLength > 0)
                {
                    var inbound = record.Direction == ConnectionDirection.Inbound;
                    var key = inbound
                        ? new TcpFlowKey(record.RemoteAddress, record.RemotePort, record.LocalAddress, record.LocalPort)
                        : new TcpFlowKey(record.LocalAddress, record.LocalPort, record.RemoteAddress, record.RemotePort);
                    hello = _assembler.Add(key, packet.TcpSequence, data.Slice(packet.PayloadOffset, packet.PayloadLength), timeUtc);
                    if (hello?.ServerName is { } name)
                    {
                        record = record with { Info = Describe(name, hello.Alpn) };
                    }
                }

                Count(record, hello);
                if (!Admit(timeUtc, record.Info.Length > 0))
                {
                    Interlocked.Increment(ref _suppressed);
                    return;
                }

                onPacket(record);
            }
        }
        // Pakete sind feindliche Eingaben: Kein Fehler darf den Lesethread beenden.
        catch (Exception)
        {
            Interlocked.Increment(ref _errors);
        }
    }

    /// <summary>Die seit dem letzten Aufruf gezählten Anteile je Fluss.</summary>
    public IReadOnlyList<PacketFlow> TakeFlows()
    {
        lock (_gate)
        {
            var result = _flows.Select(entry =>
            {
                var (key, t) = (entry.Key, entry.Value);
                return new PacketFlow(
                    key.MinuteUtc, key.Protocol, key.LocalAddress, key.LocalPort, key.RemoteAddress, key.RemotePort,
                    t.PacketsSent, t.PacketsReceived, t.BytesSent, t.BytesReceived, t.Syn, t.Fin, t.Rst,
                    t.ServerName, t.Alpn, t.Version);
            }).ToArray();
            _flows.Clear();
            return result;
        }
    }

    private static string Describe(string name, string? alpn)
    {
        var info = alpn is null ? $"TLS {name}" : $"TLS {name} (ALPN {alpn})";
        return info.Length <= MaxInfoLength ? info : info[..MaxInfoLength];
    }

    // Die Sekunde läuft nur vorwärts, damit mehrere Adapter die Grenze nicht zurücksetzen; große Sprünge
    // zurück sind eine verstellte Uhr.
    private bool Admit(DateTime timeUtc, bool named)
    {
        var second = timeUtc.Ticks / TimeSpan.TicksPerSecond;
        if (second > _second || second < _second - 5)
        {
            _second = second;
            _inSecond = 0;
            _namedInSecond = 0;
        }

        return (named ? ++_namedInSecond : ++_inSecond) <= MaxPacketsPerSecond;
    }

    private void Count(PacketRecord record, TlsClientHello? hello)
    {
        var minute = new DateTime(record.TimeUtc.Ticks - (record.TimeUtc.Ticks % TimeSpan.TicksPerMinute), DateTimeKind.Utc);
        var key = new FlowKey(
            minute, record.Protocol, record.LocalAddress, record.LocalPort, record.RemoteAddress, record.RemotePort);
        if (!_flows.TryGetValue(key, out var totals))
        {
            // Voll: Sammelzeile ohne Endpunkte, damit trotzdem jedes Paket gezählt wird.
            if (_flows.Count >= maxFlows)
            {
                key = new FlowKey(minute, record.Protocol, "", 0, "", 0);
            }

            if (!_flows.TryGetValue(key, out totals))
            {
                _flows[key] = totals = new Totals();
            }
        }

        if (record.Direction == ConnectionDirection.Inbound)
        {
            totals.PacketsReceived++;
            totals.BytesReceived += record.Length;
        }
        else
        {
            totals.PacketsSent++;
            totals.BytesSent += record.Length;
        }

        totals.Syn += (record.Flags & TcpControl.Syn) != 0 ? 1 : 0;
        totals.Fin += (record.Flags & TcpControl.Fin) != 0 ? 1 : 0;
        totals.Rst += (record.Flags & TcpControl.Rst) != 0 ? 1 : 0;
        if (hello is not null && key.LocalAddress.Length > 0)
        {
            totals.ServerName = hello.ServerName ?? totals.ServerName;
            totals.Alpn = hello.Alpn ?? totals.Alpn;
            totals.Version = hello.Version;
        }
    }

    private readonly record struct FlowKey(
        DateTime MinuteUtc, int Protocol, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort);

    private sealed class Totals
    {
        public long PacketsSent;
        public long PacketsReceived;
        public long BytesSent;
        public long BytesReceived;
        public long Syn;
        public long Fin;
        public long Rst;
        public string? ServerName;
        public string? Alpn;
        public int? Version;
    }
}
