using System.IO;

namespace OpenSentinel.UI.Shell;

/// <summary>
/// Nur eine Oberfläche je Windows-Sitzung. Ein zweiter Start bittet die erste, ihr Fenster zu zeigen.
/// Der Name allein beweist keine laufende Oberfläche, denn jedes Programm der Sitzung kann ihn belegen:
/// Es zählt nur eine Antwort.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    public const string DefaultName = @"Local\OpenSentinel.UI";

    private readonly EventWaitHandle? _show;
    private readonly EventWaitHandle? _shown;
    private RegisteredWaitHandle? _waiting;

    public SingleInstance(string name = DefaultName)
    {
        try
        {
            _show = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Show", out var createdNew);
            _shown = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Shown");
            IsFirst = createdNew;
        }
        // Mit anderer Art oder ohne Zugriff für dieses Konto belegt.
        catch (Exception exception) when (exception is UnauthorizedAccessException or WaitHandleCannotBeOpenedException or IOException)
        {
            _show?.Dispose();
            _show = null;
        }
    }

    public bool IsFirst { get; }

    /// <summary>Bittet die erste Oberfläche um ihr Fenster. False, wenn keine antwortet.</summary>
    public bool ShowFirst(TimeSpan limit)
    {
        if (_show is null || _shown is null)
        {
            return false;
        }

        _shown.Reset();
        _show.Set();
        return _shown.WaitOne(limit);
    }

    /// <param name="show">Läuft auf einem Hintergrund-Thread und ruft nach dem Zeigen <see cref="ConfirmShown"/> auf.</param>
    public void OnShowRequested(Action show)
    {
        if (_show is not null)
        {
            _waiting = ThreadPool.RegisterWaitForSingleObject(
                _show, (_, _) => show(), null, Timeout.Infinite, executeOnlyOnce: false);
        }
    }

    public void ConfirmShown() => _shown?.Set();

    public void Dispose()
    {
        _waiting?.Unregister(null);
        _show?.Dispose();
        _shown?.Dispose();
    }
}
