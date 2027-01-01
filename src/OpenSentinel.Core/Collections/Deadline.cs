namespace OpenSentinel.Core.Collections;

/// <summary>Regelmäßige Fristen nach der Systemuhr.</summary>
public static class Deadline
{
    /// <summary>
    /// Ob <paramref name="next"/> erreicht ist. Liegt es weiter als <paramref name="interval"/> in der Zukunft, wurde die
    /// Uhr zurückgestellt: Dann gilt es auch als erreicht, sonst ruhte die Arbeit, bis die Uhr wieder aufholt.
    /// </summary>
    public static bool IsDue(DateTime nowUtc, DateTime next, TimeSpan interval) => nowUtc >= next || next - nowUtc > interval;
}
