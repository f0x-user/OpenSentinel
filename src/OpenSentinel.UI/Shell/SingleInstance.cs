namespace OpenSentinel.UI.Shell;

/// <summary>
/// Nur eine Oberfläche je Windows-Sitzung. Ein zweiter Start bittet die erste, ihr Fenster zu zeigen.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    public const string DefaultName = @"Local\OpenSentinel.UI";

    private readonly Mutex _mutex;
    private readonly EventWaitHandle _show;
    private RegisteredWaitHandle? _waiting;

    public SingleInstance(string name = DefaultName)
    {
        // Es zählt nur, ob das Objekt schon besteht; gesperrt wird es nie.
        _mutex = new Mutex(false, name, out var createdNew);
        IsFirst = createdNew;
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Show");
    }

    public bool IsFirst { get; }

    public void SignalFirst() => _show.Set();

    /// <param name="show">Läuft auf einem Hintergrund-Thread.</param>
    public void OnShowRequested(Action show) =>
        _waiting = ThreadPool.RegisterWaitForSingleObject(_show, (_, _) => show(), null, Timeout.Infinite, executeOnlyOnce: false);

    public void Dispose()
    {
        _waiting?.Unregister(null);
        _show.Dispose();
        _mutex.Dispose();
    }
}
