using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Öffnet die Ablage und ersetzt sie, wenn die Datenbank beschädigt ist. Nicht threadsicher.</summary>
/// <param name="open">Öffnet die Ablage im Ordner.</param>
/// <param name="directory">Liefert den geprüften Datenordner.</param>
/// <param name="opened">Läuft nach jedem Öffnen, etwa um die Einstellungen festzuhalten.</param>
internal sealed class StoreOpener(Func<string> directory, Func<string, ProcessStore> open, Action<ProcessStore> opened, ILogger logger)
{
    // Scheitert das Anlegen der neuen Datenbank, darf der nächste Versuch nicht noch einmal beiseitestellen: Er ersetzte
    // die alte Kopie durch die halb angelegte neue.
    private bool _setAside;

    /// <param name="gap">Lücke, die gleich nach dem Öffnen gespeichert wird.</param>
    public ProcessStore Open(MonitoringGap? gap = null)
    {
        if (_setAside)
        {
            return Replace(gap);
        }

        try
        {
            return Create(gap is null ? [] : [gap]);
        }
        catch (Exception exception) when (ProcessStore.IsDamage(exception))
        {
            return Replace(gap);
        }
    }

    /// <summary>
    /// Stellt die beschädigte, schon geschlossene Datenbank beiseite und beginnt eine neue. Archive bleiben erhalten.
    /// </summary>
    public ProcessStore Replace(MonitoringGap? gap = null)
    {
        if (!_setAside)
        {
            ProcessStore.SetAside(directory());
            _setAside = true;
        }

        var replaced = new MonitoringGap(
            DateTime.UtcNow, GapKind.DatabaseReplaced, 1, "Die Datenbank war beschädigt und wurde ersetzt. Frühere Einträge und Warnungen fehlen.");
        var store = Create(gap is null ? [replaced] : [gap, replaced]);
        _setAside = false;
        ServiceLog.DatabaseReplaced(logger);
        return store;
    }

    private ProcessStore Create(IReadOnlyCollection<MonitoringGap> gaps)
    {
        var store = open(directory());
        try
        {
            opened(store);
            if (gaps.Count > 0)
            {
                store.Save([], gaps);
            }

            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }
}
