using System.Diagnostics;

namespace OpenSentinel.ETW;

/// <summary>
/// Gleicht Ereigniszeiten laufend mit der Systemuhr ab. TraceEvent rechnet sie aus dem Leistungszähler und einem
/// einzigen Abgleich beim Start der Sitzung. Stellt Windows die Uhr nach oder läuft sie anders als der Zähler,
/// entfernen sich die Ereignisse sonst immer weiter von der Systemzeit, nach der Prozesse und die Verarbeitung gehen.
/// Threadsicher.
/// </summary>
public sealed class EventClock
{
    private const int Attempts = 3;

    private readonly Func<DateTime> _utcNow;
    private readonly Func<long> _counter;
    private readonly long _frequency;
    private readonly long _start;
    private long _checked;
    private long _offset;

    public EventClock()
        : this(() => DateTime.UtcNow, Stopwatch.GetTimestamp, Stopwatch.Frequency)
    {
    }

    public EventClock(Func<DateTime> utcNow, Func<long> counter, long frequency)
    {
        _utcNow = utcNow;
        _counter = counter;
        _frequency = frequency;
        _checked = counter();
        _start = Difference();
    }

    /// <param name="timestampUtc">Die von TraceEvent berechnete Zeit eines Ereignisses derselben Sitzung.</param>
    public DateTime Correct(DateTime timestampUtc)
    {
        // Höchstens einmal je Sekunde: Diese Methode läuft für jedes Ereignis.
        var now = _counter();
        var last = Volatile.Read(ref _checked);
        if (now - last >= _frequency && Interlocked.CompareExchange(ref _checked, now, last) == last)
        {
            Volatile.Write(ref _offset, Difference() - _start);
        }

        return timestampUtc.AddTicks(Volatile.Read(ref _offset));
    }

    // Abstand zwischen Systemzeit und Zähler. Wird der Thread zwischen den Messungen unterbrochen, wäre er falsch:
    // Es zählt der Versuch mit der kürzesten Dauer.
    private long Difference()
    {
        var (best, shortest) = (0L, long.MaxValue);
        for (var i = 0; i < Attempts; i++)
        {
            var before = _counter();
            var utc = _utcNow().Ticks;
            var after = _counter();
            if (after - before < shortest)
            {
                shortest = after - before;
                var middle = before + (shortest / 2);
                best = utc - (long)((Int128)middle * TimeSpan.TicksPerSecond / _frequency);
            }
        }

        return best;
    }
}
