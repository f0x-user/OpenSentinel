using OpenSentinel.Core.Collections;

namespace OpenSentinel.Network.Capture;

/// <summary>Eine Richtung einer TCP-Verbindung.</summary>
public readonly record struct TcpFlowKey(string Source, int SourcePort, string Destination, int DestinationPort);

/// <summary>
/// Setzt ein ClientHello aus aufeinanderfolgenden Segmenten zusammen, begrenzt in Größe, Anzahl und Dauer.
/// Bei einer Lücke in der Sequenznummer wird verworfen. Nicht threadsicher.
/// </summary>
public sealed class TlsClientHelloAssembler(int maxConnections = 1000)
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly BoundedMap<TcpFlowKey, Pending> _pending = new(maxConnections);

    public int Count => _pending.Count;

    /// <returns>Das ClientHello, sobald es mit diesem Segment vollständig ist.</returns>
    public TlsClientHello? Add(TcpFlowKey key, uint sequence, ReadOnlySpan<byte> payload, DateTime timeUtc)
    {
        if (payload.IsEmpty)
        {
            return null;
        }

        if (_pending.TryGetValue(key, out var pending))
        {
            if (timeUtc - pending.StartedUtc <= Timeout)
            {
                return Continue(key, pending, sequence, payload);
            }

            _pending.Remove(key, out _);
        }

        if (!TlsClientHelloReader.LooksLikeHandshake(payload) || payload.Length > TlsClientHelloReader.MaxLength)
        {
            return null;
        }

        var result = TlsClientHelloReader.Read(payload, out var hello);
        if (result == TlsReadResult.Incomplete)
        {
            var started = new Pending(timeUtc) { Next = unchecked(sequence + (uint)payload.Length) };
            started.Data.AddRange(payload);
            _pending.Set(key, started, out _);
        }

        return hello;
    }

    private TlsClientHello? Continue(TcpFlowKey key, Pending pending, uint sequence, ReadOnlySpan<byte> payload)
    {
        var offset = unchecked((int)(sequence - pending.Next));
        // Wiederholung bereits gesammelter Daten.
        if (offset < 0)
        {
            return null;
        }

        if (offset > 0 || pending.Data.Count + payload.Length > TlsClientHelloReader.MaxLength)
        {
            _pending.Remove(key, out _);
            return null;
        }

        pending.Data.AddRange(payload);
        pending.Next = unchecked(sequence + (uint)payload.Length);
        var result = TlsClientHelloReader.Read(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(pending.Data), out var hello);
        if (result != TlsReadResult.Incomplete)
        {
            _pending.Remove(key, out _);
        }

        return hello;
    }

    private sealed class Pending(DateTime startedUtc)
    {
        public DateTime StartedUtc { get; } = startedUtc;

        public uint Next { get; set; }

        public List<byte> Data { get; } = [];
    }
}
