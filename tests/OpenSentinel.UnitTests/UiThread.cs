using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using OpenSentinel.UI.Designs;

namespace OpenSentinel.UnitTests;

/// <summary>Der eine Oberflächen-Thread der Tests mit der einen Application.</summary>
internal static class UiThread
{
    private static readonly Lazy<Dispatcher> Instance = new(Start);

    public static void Run(Action action) => Instance.Value.Invoke(action);

    /// <summary>Arbeitet alle anstehenden Aufgaben ab, auch Layout und Bindungen.</summary>
    public static void Pump() => Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);

    public static void UseTheme(string theme, string design)
    {
        var dictionaries = Application.Current.Resources.MergedDictionaries;
        dictionaries.Clear();
        dictionaries.Add(Fluent(theme));
        Design.Find(design).Apply(Application.Current.Resources, highContrast: false);
    }

    public static ResourceDictionary Fluent(string theme) => new()
    {
        Source = new Uri($"pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.{theme}.xaml", UriKind.Absolute),
    };

    private static Dispatcher Start()
    {
        var ready = new TaskCompletionSource<Dispatcher>();
        var thread = new Thread(() =>
        {
            _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            UseTheme("Light", "classic");
            PresentationTraceSources.Refresh();
            ready.SetResult(Dispatcher.CurrentDispatcher);
            Dispatcher.Run();
        })
        { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return ready.Task.GetAwaiter().GetResult();
    }
}
