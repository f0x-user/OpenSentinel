using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using OpenSentinel.Core.Alerts;
using OpenSentinel.UI.Designs;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.Shell;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.UnitTests;

/// <summary>
/// Allein ausgeführte Tests: Der Wechsel erzwingt Speicherbereinigungen, die Messungen anderer Tests stören, und
/// hinterlässt abgekoppelte Listencontainer, deren Meldungen sonst spätere Ansichtstests träfen.
/// </summary>
[CollectionDefinition(nameof(DesignTests), DisableParallelization = true)]
[Collection(nameof(DesignTests))]
public sealed class DesignTests : IDisposable
{
    private readonly TempDirectory _directory = new();
    private readonly FakeClient _client = new();

    private static Design Classic => Design.Find("classic");

    private static Design Modern => Design.Find("modern");

    public void Dispose() => _directory.Dispose();

    [Theory]
    [InlineData("classic", "classic")]
    [InlineData("modern", "modern")]
    [InlineData("Classic", "modern")]
    [InlineData("anders", "modern")]
    [InlineData("", "modern")]
    [InlineData(null, "modern")]
    public void Unbekannt_oder_fehlend_ergibt_Modern(string? id, string expected) => Assert.Equal(expected, Design.Find(id).Id);

    [Fact]
    public void Wechsel_hin_und_zurueck_hinterlaesst_nichts_Doppeltes() => UiThread.Run(() =>
    {
        UiThread.UseTheme("Light", "classic");
        var resources = Application.Current.Resources;

        Assert.Equal(["Fluent.Light.xaml", "Classic/Theme.xaml"], Names(resources));
        Modern.Apply(resources, highContrast: false);
        Assert.Equal(["Fluent.Light.xaml", "Modern/Palette.Light.xaml", "Modern/Theme.xaml"], Names(resources));
        var applied = resources.MergedDictionaries.ToList();
        Modern.Apply(resources, highContrast: false);
        Assert.Equal(applied, resources.MergedDictionaries);
        Classic.Apply(resources, highContrast: false);
        Assert.Equal(["Fluent.Light.xaml", "Classic/Theme.xaml"], Names(resources));
    });

    [Fact]
    public void Palette_folgt_hell_dunkel_und_Kontrast_ohne_die_Vorlagen_neu_zu_laden() => UiThread.Run(() =>
    {
        UiThread.UseTheme("Light", "modern");
        var resources = Application.Current.Resources;
        var theme = resources.MergedDictionaries[^1];

        // So tauscht WPF beim Wechsel von Windows das Wörterbuch von Fluent: an derselben Stelle.
        resources.MergedDictionaries[0] = UiThread.Fluent("Dark");
        Modern.Apply(resources, highContrast: false);
        Assert.Equal(["Fluent.Dark.xaml", "Modern/Palette.Dark.xaml", "Modern/Theme.xaml"], Names(resources));
        Assert.Same(theme, resources.MergedDictionaries[^1]);

        Modern.Apply(resources, highContrast: true);
        Assert.Equal(["Fluent.Dark.xaml", "Modern/Palette.HighContrast.xaml", "Modern/Theme.xaml"], Names(resources));
        Assert.Same(theme, resources.MergedDictionaries[^1]);
        Assert.NotNull(Application.Current.FindResource("Ink"));

        // Überschreibt eine Palette die Schriftfarbe, zählt trotzdem die von Fluent.
        var own = new ResourceDictionary { ["TextFillColorPrimaryBrush"] = Brushes.Black };
        resources.MergedDictionaries.Add(own);
        Modern.Apply(resources, highContrast: false);
        Assert.Equal("Modern/Palette.Dark.xaml", Names(resources)[1]);
    });

    [Theory]
    [InlineData(PageKind.Alerts)]
    [InlineData(PageKind.Processes)]
    [InlineData(PageKind.Timeline)]
    public void Wechsel_behaelt_Seite_und_Auswahl(PageKind page) => Switching(() =>
    {
        var main = CreateMain();
        var host = new WindowHost(main, new PopupViewModel(_client, new FixedTime()), Offscreen(Classic));
        host.ShowMainWindow();
        main.RefreshAsync().GetAwaiter().GetResult();
        main.Processes.RefreshAsync().GetAwaiter().GetResult();
        main.Alerts.Selected = main.Alerts.Items[0];
        main.Processes.Selected = main.Processes.Rows.First(row => row.Pid == 4001);
        main.Timeline.SelectedRange = main.Timeline.Ranges[^1];
        main.Timeline.SearchAsync().GetAwaiter().GetResult();
        main.Timeline.Selected = main.Timeline.Rows[0];
        main.SelectedPage = page;
        UiThread.Pump();
        var selected = Selection(main);

        host.Use(Offscreen(Modern));
        UiThread.Pump();

        Assert.IsType<UI.Designs.Modern.MainWindow>(host.MainWindow);
        Assert.Equal(page, main.SelectedPage);
        Assert.Equal(selected, Selection(main));

        host.Use(Offscreen(Classic));
        UiThread.Pump();

        Assert.IsType<UI.Designs.Classic.MainWindow>(host.MainWindow);
        Assert.Equal(page, main.SelectedPage);
        Assert.Equal(selected, Selection(main));
        Close(host);

        static object?[] Selection(MainViewModel main) =>
        [
            main.Alerts.Selected, main.Alerts.SelectedFilter, main.Processes.Selected, main.Timeline.Selected,
            main.Timeline.SelectedRange, main.Settings.SelectedLanguage, main.Settings.SelectedDesign,
        ];
    });

    [Fact]
    public void Wahl_in_der_Liste_ersetzt_das_Fenster_und_laesst_das_alte_los() => Switching(() =>
    {
        var main = CreateMain();
        var host = new WindowHost(main, new PopupViewModel(_client, new FixedTime()), Offscreen(Classic));
        main.Settings.DesignChanged += id => Application.Current.Dispatcher.BeginInvoke(() => host.Use(Offscreen(Design.Find(id))));
        host.ShowMainWindow();
        main.SelectedPage = PageKind.Settings;
        UiThread.Pump();
        var windows = CountMainWindows();

        var old = ChooseModern(host);
        UiThread.Pump();

        Assert.IsType<UI.Designs.Modern.MainWindow>(host.MainWindow);
        Assert.Equal("modern", main.Settings.SelectedDesign.Id);
        Assert.Equal("de", main.Settings.SelectedLanguage.Code);
        Assert.Equal(PageKind.Settings, main.SelectedPage);
        Assert.Equal("modern", new UiSettingsStore(_directory.File("ui.json")).Load().Design);
        Assert.True(main.IsWindowVisible);
        Assert.Equal(windows, CountMainWindows());

        Assert.True(IsCollected(old), "Das alte Fenster wird noch festgehalten.");
        Close(host);
    });

    // Eigene Methode: Die Fensterliste ist eine Kopie, die sonst auf dem Stapel das alte Fenster festhielte.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int CountMainWindows() => Application.Current.Windows.OfType<MainWindowBase>().Count();

    // WPF lässt ein geschlossenes Fenster erst nach seinen nachrangigen Aufgaben los.
    private static bool IsCollected(WeakReference<Window> window)
    {
        for (var attempt = 0; attempt < 20; attempt++)
        {
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.SystemIdle);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            if (!window.TryGetTarget(out _))
            {
                return true;
            }

            Thread.Sleep(100);
        }

        return false;
    }

    // Eigene Methode, damit der Test selbst das alte Fenster nicht festhält.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference<Window> ChooseModern(WindowHost host)
    {
        var old = host.MainWindow!;
        var list = Descendants<ComboBox>(old).Single(box => box.ItemsSource is IReadOnlyList<DesignOption>);
        list.SelectedItem = list.Items.Cast<DesignOption>().Single(option => option.Id == "modern");
        return new WeakReference<Window>(old);
    }

    [Theory]
    [InlineData(WindowState.Normal, false)]
    [InlineData(WindowState.Maximized, false)]
    [InlineData(WindowState.Normal, true)]
    [InlineData(WindowState.Maximized, true)]
    public void Wechsel_behaelt_Lage_Zustand_und_Sichtbarkeit(WindowState state, bool hidden) => Switching(() =>
    {
        var main = CreateMain();
        var host = new WindowHost(main, new PopupViewModel(_client, new FixedTime()), Offscreen(Classic));
        host.ShowMainWindow();
        var old = host.MainWindow!;
        (old.Left, old.Top, old.Width, old.Height) = (-19000, 40, 1000, 700);
        old.WindowState = state;
        UiThread.Pump();
        var bounds = old.RestoreBounds;
        if (hidden)
        {
            // Schließen blendet nur aus.
            old.Close();
        }

        UiThread.Pump();
        host.Use(Offscreen(Modern));
        UiThread.Pump();

        // Ausgeblendet entsteht das neue Fenster erst beim Öffnen.
        Assert.Equal(hidden, host.MainWindow is null);
        Assert.Equal(!hidden, main.IsWindowVisible);
        if (!hidden)
        {
            Assert.True(host.MainWindow!.IsVisible);
            Assert.Equal(state, host.MainWindow.WindowState);
        }

        host.ShowMainWindow();
        UiThread.Pump();
        var window = host.MainWindow!;
        Assert.NotSame(old, window);
        Assert.True(main.IsWindowVisible);
        Assert.Equal(state, window.WindowState);
        window.WindowState = WindowState.Normal;
        UiThread.Pump();
        Assert.Equal((bounds.Width, bounds.Height), (window.Width, window.Height));
        Close(host);
    });

    [Fact]
    public void Wechsel_eines_minimierten_Fensters_oeffnet_es_wie_zuvor() => Switching(() =>
    {
        var main = CreateMain();
        var host = new WindowHost(main, new PopupViewModel(_client, new FixedTime()), Offscreen(Classic));
        host.ShowMainWindow();
        host.MainWindow!.WindowState = WindowState.Maximized;
        UiThread.Pump();
        host.MainWindow.WindowState = WindowState.Minimized;
        UiThread.Pump();

        host.Use(Offscreen(Modern));
        UiThread.Pump();
        Assert.Null(host.MainWindow);

        // Auch ein zweiter Wechsel davor verliert den Zustand nicht.
        host.Use(Offscreen(Classic));
        host.Use(Offscreen(Modern));
        host.ShowMainWindow();
        UiThread.Pump();
        var window = Assert.IsType<UI.Designs.Modern.MainWindow>(host.MainWindow);
        Assert.True(window.IsVisible);
        Assert.Equal(WindowState.Maximized, window.WindowState);
        Close(host);
    });

    [Fact]
    public void Ersetztes_Popup_loest_kein_Spaeter_aus_geschlossenes_schon() => Switching(() =>
    {
        var popup = new PopupViewModel(_client, new FixedTime());
        var host = new WindowHost(CreateMain(), popup, Classic);
        popup.AddAsync([SampleData.Alert(2, RiskLevel.High)]).GetAwaiter().GetResult();
        host.UpdatePopup();
        var old = host.PopupWindow!;

        host.Use(Modern);
        UiThread.Pump();

        Assert.True(popup.HasItems);
        Assert.False(old.IsVisible);
        var window = Assert.IsType<UI.Designs.Modern.PopupWindow>(host.PopupWindow);
        Assert.True(window.IsVisible);
        Assert.Null(host.MainWindow);

        window.Close();
        Assert.False(popup.HasItems);
        Assert.Null(host.PopupWindow);
    });

    // Verdrahtet wie in der Anwendung: Jede Änderung gleicht das Fenster ab, auch mitten im Schließen.
    [Theory]
    [InlineData("classic")]
    [InlineData("modern")]
    public void Popup_laesst_sich_ueber_das_Fenster_schliessen_und_oeffnet_sich_wieder(string design) => UiThread.Run(() =>
    {
        UiThread.UseTheme("Light", design);
        var popup = new PopupViewModel(_client, new FixedTime());
        var host = new WindowHost(CreateMain(), popup, Design.Find(design));
        popup.PropertyChanged += (_, _) => host.UpdatePopup();
        popup.AddAsync([SampleData.Alert(2, RiskLevel.High)]).GetAwaiter().GetResult();
        var window = host.PopupWindow!;
        UiThread.Pump();

        // Darunter bleibt Platz für den Hinweis von Windows.
        Assert.InRange(window.Top + window.ActualHeight, 0, SystemParameters.WorkArea.Bottom - PopupWindowBase.HintHeight);

        window.Close();

        Assert.False(popup.HasItems);
        Assert.False(window.IsVisible);
        Assert.Null(host.PopupWindow);

        popup.AddAsync([SampleData.Alert(2, RiskLevel.High)]).GetAwaiter().GetResult();
        Assert.True(host.PopupWindow!.IsVisible);
        popup.LaterCommand.Execute(null);
        Assert.Null(host.PopupWindow);
    });

    [Theory]
    [InlineData("classic")]
    [InlineData("modern")]
    public void Fenster_traegt_das_Symbol_in_klein_und_gross(string design) => UiThread.Run(() =>
    {
        UiThread.UseTheme("Light", design);

        // Angezeigt, damit die Bindungen des Fensters aufgelöst werden.
        var window = Offscreen(Design.Find(design)).CreateMainWindow();
        window.ShowActivated = false;
        window.Show();
        UiThread.Pump();

        var icon = Assert.IsAssignableFrom<BitmapFrame>(window.Icon);
        var sizes = icon.Decoder.Frames.Select(frame => frame.PixelWidth).ToList();
        Assert.Contains(16, sizes);
        Assert.Contains(32, sizes);
        window.Close();
    });

    [Fact]
    public void Einstellungsseite_speichert_das_Design_und_benennt_es_mit_der_Sprache()
    {
        var file = _directory.File("ui.json");
        var view = new SettingsViewModel(new UiSettingsStore(file), new FakeAutostart(), new FakeWindowsNotifications());
        var chosen = new List<string>();
        view.DesignChanged += chosen.Add;
        Assert.Equal(["Modern", "Klassisch"], view.Designs.Select(option => option.Name));
        Assert.Equal("modern", view.SelectedDesign.Id);
        Assert.False(File.Exists(file));

        view.SelectedDesign = view.Designs[1];

        Assert.Equal(["classic"], chosen);
        Assert.Equal("classic", new UiSettingsStore(file).Load().Design);

        view.SelectedDesign = null!;
        Assert.Same(view.Designs[1], view.SelectedDesign);
        var selected = view.SelectedDesign;
        view.SelectedLanguage = view.Languages.Single(language => language.Code == "en");
        view.Relocalize();

        Assert.Same(selected, view.SelectedDesign);
        Assert.Equal(["Modern", "Classic"], view.Designs.Select(option => option.Name));
        Assert.Equal("Classic", selected.ToString());
        Assert.Equal(["classic"], chosen);
        Assert.Equal(
            "classic",
            new SettingsViewModel(new UiSettingsStore(file), new FakeAutostart(), new FakeWindowsNotifications()).SelectedDesign.Id);
    }

    // Gespeichert ist „Klassisch“, wie das Fenster, mit dem die Tests beginnen.
    private MainViewModel CreateMain()
    {
        var store = new UiSettingsStore(_directory.File("ui.json"));
        store.Save(new UiSettings(Design: "classic"));
        return new(
            _client, _client, new FixedTime(),
            new SettingsViewModel(store, new FakeAutostart(), new FakeWindowsNotifications()));
    }

    // Ein Wechsel darf auch beim Abbau der alten Fenster keine Bindungsfehler hinterlassen.
    private static void Switching(Action test) => UiThread.Run(() =>
    {
        UiThread.UseTheme("Light", "classic");
        using var errors = BindingErrors.Listen();
        test();
        UiThread.Pump();
        Assert.Empty(errors.Messages);
    });

    // Die Hauptfenster der Tests liegen neben dem Bildschirm.
    private static Design Offscreen(Design design) => design with
    {
        CreateMainWindow = () =>
        {
            var window = design.CreateMainWindow();
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            (window.Left, window.Top) = (-20000, 0);
            window.ShowInTaskbar = false;
            return window;
        },
    };

    private static void Close(WindowHost host)
    {
        host.IsExiting = true;
        host.MainWindow?.Close();
        host.PopupWindow?.Close();
    }

    private static List<string> Names(ResourceDictionary resources) =>
        [.. resources.MergedDictionaries.Where(entry => entry.Source is not null)
            .Select(entry => string.Join('/', entry.Source.OriginalString.Split('/')[^2..])
            .Replace("Themes/", "", StringComparison.Ordinal))];

    private static IEnumerable<T> Descendants<T>(DependencyObject parent)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is T match)
            {
                yield return match;
            }

            foreach (var nested in Descendants<T>(child))
            {
                yield return nested;
            }
        }
    }
}
