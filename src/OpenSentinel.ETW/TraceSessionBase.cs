using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using OpenSentinel.Core.Text;

namespace OpenSentinel.ETW;

public sealed record TraceSessionNames(
    string CoreSession = "OpenSentinel-Core",
    string SystemSession = "OpenSentinel-System",
    string FileSession = "OpenSentinel-Volume",
    string RegistrySession = "OpenSentinel-Registry",
    string InventorySession = "OpenSentinel-Inventory",
    string NetworkSession = "OpenSentinel-Network",
    string ModuleSession = "OpenSentinel-Modules",
    string WmiSession = "OpenSentinel-Wmi");

/// <summary>Stände der Zähler seit dem Start der Sitzung.</summary>
public readonly record struct TraceCounters(long ReadErrors, long Dropped, long EventsLost);

/// <summary>
/// Gemeinsames der ETW-Sitzungen: Verarbeitungsthread je Sitzung, Meldung eines unerwarteten Endes, Zähler
/// und Beenden nur der eigenen Sitzungen. Ein Objekt wird nur einmal gestartet; für einen Neustart wird
/// ein neues angelegt.
/// </summary>
public abstract class TraceSessionBase : IDisposable
{
    private readonly TaskCompletionSource<LocalText> _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<TraceEventSession> _owned = [];
    private readonly List<(TraceEventSession Session, Thread Thread)> _running = [];
    private readonly EventClock _clock = new();
    private long _readErrors;
    private long _dropped;
    private long _eventsLost;
    private volatile bool _stopping;

    /// <summary>Wird erfüllt, wenn eine Sitzung ohne eigenes Zutun endet; das Ergebnis beschreibt den Grund.</summary>
    public Task<LocalText> Ended => _ended.Task;

    public abstract void Start();

    public TraceCounters ReadCounters()
    {
        if (!_stopping && !_ended.Task.IsCompleted)
        {
            try
            {
                _eventsLost = _running.Sum(entry => (long)entry.Session.EventsLost);
            }
            // Gerade von außen beendet: Die Abfrage scheitert, bevor das Ende gemeldet ist. Der letzte Stand bleibt.
            catch (Exception)
            {
            }
        }

        return new TraceCounters(Interlocked.Read(ref _readErrors), Interlocked.Read(ref _dropped), _eventsLost);
    }

    /// <summary>
    /// Beendet eine nach einem harten Abbruch verwaiste Sitzung, die der Dienst nicht mehr braucht. Benötigte
    /// übernimmt der nächste Start unter demselben Namen.
    /// </summary>
    public static void StopLeftover(string name)
    {
        using var session = TraceEventSession.GetActiveSession(name);
        session?.Stop(noThrow: true);
    }

    /// <summary>Beendet die eigenen Sitzungen.</summary>
    public void Stop()
    {
        if (_stopping)
        {
            return;
        }

        _stopping = true;
        foreach (var (session, thread) in _running)
        {
            // Eine von außen beendete Sitzung wird nicht erneut angehalten: Der Name kann inzwischen neu vergeben sein.
            if (session.StopOnDispose)
            {
                session.Stop(noThrow: true);
            }

            thread.Join(TimeSpan.FromSeconds(10));
        }

        foreach (var session in _owned)
        {
            session.Dispose();
        }

        OnStopped();
    }

    public void Dispose()
    {
        Stop();
        GC.SuppressFinalize(this);
    }

    /// <summary>Nach dem Beenden aller Sitzungen.</summary>
    protected virtual void OnStopped()
    {
    }

    /// <summary>Zeit eines Ereignisses nach der Systemuhr.</summary>
    protected DateTime Time(TraceEvent data) => _clock.Correct(data.TimeStamp.ToUniversalTime());

    protected void CountReadError() => Interlocked.Increment(ref _readErrors);

    protected void CountDropped() => Interlocked.Increment(ref _dropped);

    /// <summary>Merkt die Sitzung zum Freigeben vor, auch wenn ihr Start danach scheitert.</summary>
    protected TraceEventSession Own(TraceEventSession session)
    {
        _owned.Add(session);
        return session;
    }

    protected void Listen(TraceEventSession session)
    {
        var name = session.SessionName;
        var thread = new Thread(() =>
        {
            var reason = LocalText.Of("gap.stoppedExternally");
            try
            {
                session.Source.Process();
            }
            catch (Exception exception)
            {
                reason = LocalText.Literal(exception.Message);
            }

            if (!_stopping)
            {
                session.StopOnDispose = false;
                _ended.TrySetResult(LocalText.Of("gap.sessionEnded", LocalText.Literal(name), reason));
            }
        })
        {
            IsBackground = true,
            Name = name,
        };
        thread.Start();
        _running.Add((session, thread));
    }
}
