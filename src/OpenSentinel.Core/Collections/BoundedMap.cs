using System.Diagnostics.CodeAnalysis;

namespace OpenSentinel.Core.Collections;

/// <summary>
/// Begrenzte Zuordnung. Ist sie voll, wird der am längsten nicht neu gesetzte Eintrag verdrängt.
/// Nicht threadsicher.
/// </summary>
public sealed class BoundedMap<TKey, TValue>(int capacity, IEqualityComparer<TKey>? comparer = null)
    where TKey : notnull
{
    private readonly Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>> _nodes = new(comparer);
    private readonly LinkedList<(TKey Key, TValue Value)> _order = new();

    public int Count => _nodes.Count;

    public bool TryGetValue(TKey key, [MaybeNullWhen(false)] out TValue value)
    {
        var found = _nodes.TryGetValue(key, out var node);
        value = found ? node!.Value.Value : default;
        return found;
    }

    /// <summary>Setzt oder ersetzt den Eintrag. <see langword="true"/>, wenn dafür ein anderer verdrängt wurde.</summary>
    public bool Set(TKey key, TValue value, [MaybeNullWhen(false)] out TValue evicted)
    {
        evicted = default;
        if (_nodes.TryGetValue(key, out var node))
        {
            node.Value = (key, value);
            _order.Remove(node);
            _order.AddLast(node);
            return false;
        }

        var full = _nodes.Count >= capacity;
        if (full)
        {
            var oldest = _order.First!;
            evicted = oldest.Value.Value;
            _nodes.Remove(oldest.Value.Key);
            _order.RemoveFirst();
        }

        _nodes[key] = _order.AddLast((key, value));
        return full;
    }

    public bool Remove(TKey key, [MaybeNullWhen(false)] out TValue value)
    {
        if (!_nodes.Remove(key, out var node))
        {
            value = default;
            return false;
        }

        _order.Remove(node);
        value = node.Value.Value;
        return true;
    }
}
