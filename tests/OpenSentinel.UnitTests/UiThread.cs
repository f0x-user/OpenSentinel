using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;

namespace OpenSentinel.UnitTests;

/// <summary>Der eine Oberflächen-Thread der Tests mit der einen Application.</summary>
internal static class UiThread
{
    private static readonly Lazy<Dispatcher> Instance = new(Start);

    public static void Run(Action action) => Instance.Value.Invoke(action);

    /// <summary>Arbeitet alle anstehenden Aufgaben ab, auch Layout und Bindungen.</summary>
    public static void Pump() => Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);

    public static void UseTheme(string theme)
    {
        var dictionaries = Application.Current.Resources.MergedDictionaries;
        dictionaries.Clear();
        dictionaries.Add(Load($"/PresentationFramework.Fluent;component/Themes/Fluent.{theme}.xaml"));
        dictionaries.Add(Load("/OpenSentinel.UI;component/Theme.xaml"));
    }

    private static ResourceDictionary Load(string path) =>
        new() { Source = new Uri("pack://application:,,," + path, UriKind.Absolute) };

    private static Dispatcher Start()
    {
        var ready = new TaskCompletionSource<Dispatcher>();
        var thread = new Thread(() =>
        {
            _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            UseTheme("Light");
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
