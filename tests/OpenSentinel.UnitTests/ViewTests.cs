using System.Diagnostics;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using OpenSentinel.Core.Alerts;
using OpenSentinel.UI.Localization;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;
using OpenSentinel.UI.Views;

namespace OpenSentinel.UnitTests;

/// <summary>
/// Lädt jede Seite und das Popup mit erfundenen Daten und wertet Bindungsfehler als Fehlschlag. Mit
/// OPENSENTINEL_SCREENSHOTS entstehen zusätzlich Bilder in hell und dunkel.
/// </summary>
public class ViewTests
{
    private static readonly string? Screenshots = Environment.GetEnvironmentVariable("OPENSENTINEL_SCREENSHOTS");

    public static TheoryData<PageKind, string, int, int> Pages()
    {
        var data = new TheoryData<PageKind, string, int, int>();
        foreach (var page in Enum.GetValues<PageKind>())
        {
            data.Add(page, "Light", 1200, 800);
            data.Add(page, "Dark", 1200, 800);
            data.Add(page, "Light", 900, 600);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public void Seite_laedt_ohne_Bindungsfehler(PageKind page, string theme, int width, int height) => Check(theme, () =>
    {
        using var directory = new TempDirectory();
        var client = new FakeClient();
        var main = new MainViewModel(
            client, client, new FixedTime(),
            new SettingsViewModel(new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications { Disabled = true }));
        var window = new MainWindow { DataContext = main };

        // Erst leer anzeigen, dann füllen, wie beim echten Start.
        var root = Show(window, width, height);
        main.RefreshAsync().GetAwaiter().GetResult();
        main.SelectedPage = page;
        UiThread.Pump();
        switch (page)
        {
            case PageKind.Alerts:
                main.Alerts.Selected = main.Alerts.Items[0];
                break;
            case PageKind.Processes:
                main.Processes.RefreshAsync().GetAwaiter().GetResult();
                main.Processes.Selected = main.Processes.Rows.First(row => row.Pid == 4001);
                break;
            case PageKind.Timeline:
                main.Timeline.SetProcess(SampleData.Key(4001), "übertragungsdienst.exe");
                main.Timeline.SelectedRange = main.Timeline.Ranges[^1];
                main.Timeline.SearchAsync().GetAwaiter().GetResult();
                main.Timeline.Selected = main.Timeline.Rows[0];
                break;
        }

        UiThread.Pump();
        if (page is PageKind.Processes or PageKind.Timeline)
        {
            // Die Zeilen müssen Spalten zeigen, nicht nur den Text des Objekts.
            Assert.NotEmpty(Descendants<GridViewRowPresenter>(window));
        }

        Save(window, root, $"{page}-{theme}-{width}");
        window.Close();
    });

    [Theory]
    [InlineData("Light")]
    [InlineData("Dark")]
    public void Zustaende_ohne_Daten_und_ohne_Verbindung_laden(string theme) => Check(theme, () =>
    {
        using var directory = new TempDirectory();
        var client = new FakeClient();
        var main = new MainViewModel(
            client, client, new FixedTime(),
            new SettingsViewModel(new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications { Disabled = true }));
        var window = new MainWindow { DataContext = main };
        var root = Show(window, 900, 600);
        foreach (var page in Enum.GetValues<PageKind>().Reverse())
        {
            client.Answer = (_, _) => Task.FromException<Core.Messages.PipeResponse>(
                new UI.Connection.ConnectionException(UI.Connection.ConnectionFailure.NotRunning));
            main.SelectedPage = page;
            main.RefreshAsync().GetAwaiter().GetResult();
            UiThread.Pump();
        }

        Save(window, root, $"Getrennt-{theme}");
        client.Answer = (request, _) => Task.FromResult(SampleData.Answer(request));
        main.RefreshAsync().GetAwaiter().GetResult();
        client.Answer = (_, _) => Task.FromException<Core.Messages.PipeResponse>(
            new UI.Connection.ConnectionException(UI.Connection.ConnectionFailure.UntrustedServer));
        main.RefreshAsync().GetAwaiter().GetResult();
        UiThread.Pump();
        Save(window, root, $"Veraltet-{theme}");
        window.Close();
    });

    [Theory]
    [InlineData(PageKind.Overview, "Übersicht", "Overview")]
    [InlineData(PageKind.Alerts, "Warnungen", "Alerts")]
    [InlineData(PageKind.Processes, "Prozesse", "Processes")]
    [InlineData(PageKind.Timeline, "Zeitleiste", "Timeline")]
    [InlineData(PageKind.Settings, "Einstellungen", "Settings")]
    public void Sprachwechsel_aendert_die_offene_Seite_sofort(PageKind page, string german, string english) => Check("Light", () =>
    {
        using var directory = new TempDirectory();
        var client = new FakeClient();
        var settings = new SettingsViewModel(
            new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications(), Localizer.Current);
        var main = new MainViewModel(client, client, new FixedTime(), settings);
        var window = new MainWindow { DataContext = main };
        var root = Show(window, 1200, 800);
        try
        {
            main.RefreshAsync().GetAwaiter().GetResult();
            main.SelectedPage = page;
            UiThread.Pump();
            Assert.Contains(german, Texts(window));

            settings.SelectedLanguage = settings.Languages.Single(language => language.Code == "en");
            UiThread.Pump();

            Assert.Contains(english, Texts(window));
            Assert.DoesNotContain(german, Texts(window));
            Save(window, root, $"{page}-en");
        }
        finally
        {
            Localizer.Current.Language = "de";
            window.Close();
        }

        static List<string> Texts(Window window) => [.. Descendants<TextBlock>(window).Select(block => block.Text)];
    });

    [Theory]
    [InlineData("Light")]
    [InlineData("Dark")]
    public void Popup_laedt_und_nimmt_den_Fokus_nicht(string theme) => Check(theme, () =>
    {
        var popup = new PopupViewModel(new FakeClient(), new FixedTime());
        popup.AddAsync([.. SampleData.Alerts().Where(alert => alert.Level >= RiskLevel.High)]).GetAwaiter().GetResult();
        var window = new PopupWindow { DataContext = popup };
        Assert.False(window.ShowActivated);
        Assert.True(window.Topmost);
        window.Show();
        UiThread.Pump();
        Assert.False(window.IsActive);
        popup.NextCommand.Execute(null);
        UiThread.Pump();
        popup.PreviousCommand.Execute(null);
        UiThread.Pump();
        Save(window, (FrameworkElement)window.Content, $"Popup-{theme}");

        // Schließen über das Fenster heißt „Später“.
        window.Close();
        Assert.False(popup.HasItems);
    });

    [Theory]
    [InlineData("Light")]
    [InlineData("Dark")]
    [InlineData("HC")]
    public void Regler_der_Meldestufe(string theme) => Check(theme == "HC" ? "Light" : theme, () =>
    {
        using var directory = new TempDirectory();
        var client = new FakeClient();
        var settings = new SettingsViewModel(
            new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications());
        var main = new MainViewModel(client, client, new FixedTime(), settings);
        var window = new MainWindow { DataContext = main };
        if (theme == "HC")
        {
            // Ein Fluent-Thema mit Herkunftsangabe ersetzt WPF durch das von Windows, darum nur die Einträge am Fenster.
            // Die Farben sind die Systemfarben, ohne eingeschalteten hohen Kontrast also die gewöhnlichen.
            var contrast = new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.HC.xaml", UriKind.Absolute),
            };
            foreach (var key in contrast.Keys)
            {
                window.Resources[key] = contrast[key];
            }
        }

        var root = Show(window, 900, 700);
        main.RefreshAsync().GetAwaiter().GetResult();
        main.SelectedPage = PageKind.Settings;
        UiThread.Pump();

        var slider = Assert.Single(Descendants<Slider>(window));
        Assert.True(slider.Focusable && slider.IsSnapToTickEnabled);
        Assert.Equal((1, 5, 3), (slider.Minimum, slider.Maximum, slider.Value));
        var peer = UIElementAutomationPeer.CreatePeerForElement(slider);
        Assert.Equal("Meldestufe", peer.GetName());
        Assert.StartsWith("Ab Mittel (Standard). ", peer.GetHelpText(), StringComparison.Ordinal);
        Assert.DoesNotContain(Visible(window), text => text == Localizer.Current["Settings.CriticalOnly"]);
        Save(window, root, $"Meldestufe-{theme}-3");

        // Die Befehle hinter Pfeiltasten und Pos1.
        Slider.IncreaseSmall.Execute(null, slider);
        UiThread.Pump();
        Assert.Equal(4, settings.NotifyLevel);
        Assert.Contains("Ab Niedrig", Visible(window));
        Slider.MinimizeValue.Execute(null, slider);
        UiThread.Pump();

        Assert.Equal(1, settings.NotifyLevel);
        Assert.Contains("Nur Kritisch", Visible(window));
        Assert.Contains(Localizer.Current["Settings.CriticalOnly"], Visible(window));
        Assert.StartsWith("Nur Kritisch. ", peer.GetHelpText(), StringComparison.Ordinal);
        Save(window, root, $"Meldestufe-{theme}-1");
        window.Close();

        static List<string> Visible(Window window) =>
            [.. Descendants<TextBlock>(window).Where(block => block.IsVisible).Select(block => block.Text)];
    });

    [Theory]
    [InlineData("Light")]
    [InlineData("Dark")]
    public void Export_in_Warnung_Prozess_Einstellungen_und_Statuszeile(string theme) => Check(theme, () =>
    {
        using var directory = new TempDirectory();
        var client = new FakeClient();
        var running = new TaskCompletionSource<int>();
        var shell = new FakeExportShell { Run = () => running.Task };
        var main = new MainViewModel(
            client, client, new FixedTime(),
            new SettingsViewModel(new UiSettingsStore(directory.File("ui.json")), new FakeAutostart(), new FakeWindowsNotifications()),
            shell);
        var window = new MainWindow { DataContext = main };
        var root = Show(window, 900, 600);
        main.RefreshAsync().GetAwaiter().GetResult();

        main.SelectedPage = PageKind.Alerts;
        main.Alerts.Selected = main.Alerts.Items[0];
        UiThread.Pump();
        var button = Assert.Single(Buttons(window, "Programm exportieren…"));
        Assert.True(button.IsEnabled);
        Assert.Equal(SampleData.LongPath, button.CommandParameter);
        Save(window, root, $"Export-Warnung-{theme}");

        main.SelectedPage = PageKind.Processes;
        main.Processes.RefreshAsync().GetAwaiter().GetResult();
        main.Processes.Selected = main.Processes.Rows.First(row => row.Pid == 4001);
        UiThread.Pump();
        Assert.True(Assert.Single(Buttons(window, "Programm exportieren…")).IsEnabled);
        Save(window, root, $"Export-Prozess-{theme}");

        main.SelectedPage = PageKind.Settings;
        UiThread.Pump();
        var all = Assert.Single(Buttons(window, "Alle Daten exportieren…"));
        Assert.True(all.IsEnabled);
        Assert.Empty(Buttons(window, "Ordner öffnen"));
        all.BringIntoView();
        UiThread.Pump();
        Save(window, root, $"Export-Einstellungen-{theme}");

        all.Command.Execute(null);
        UiThread.Pump();
        Assert.False(all.IsEnabled);
        Assert.Contains("Export läuft", Descendants<TextBlock>(window).Where(block => block.IsVisible).Select(block => block.Text));
        Save(window, root, $"Export-laeuft-{theme}");

        running.SetResult(0);
        UiThread.Pump();
        Assert.True(all.IsEnabled);
        Assert.Single(Buttons(window, "Ordner öffnen"));
        Save(window, root, $"Export-fertig-{theme}");

        client.Answer = (_, _) => Task.FromException<Core.Messages.PipeResponse>(
            new UI.Connection.ConnectionException(UI.Connection.ConnectionFailure.NotRunning));
        main.RefreshAsync().GetAwaiter().GetResult();
        UiThread.Pump();
        Assert.False(all.IsEnabled);
        Assert.Contains(
            Localizer.Current["Export.NoService"],
            Descendants<TextBlock>(window).Where(block => block.IsVisible).Select(block => block.Text));
        Assert.True(ToolTipService.GetShowOnDisabled(button));
        all.BringIntoView();
        UiThread.Pump();
        Save(window, root, $"Export-gesperrt-{theme}");
        window.Close();

        static List<Button> Buttons(Window window, string text) =>
            [.. Descendants<Button>(window).Where(button => button.IsVisible && button.Content as string == text)];
    });

    [Theory]
    [InlineData(WindowState.Normal)]
    [InlineData(WindowState.Maximized)]
    public void Minimieren_blendet_aus_und_Oeffnen_stellt_die_Groesse_wieder_her(WindowState state) => UiThread.Run(() =>
    {
        var window = new MainWindow { ShowActivated = false };
        window.Show();
        window.WindowState = state;
        UiThread.Pump();

        window.WindowState = WindowState.Minimized;
        UiThread.Pump();
        Assert.False(window.IsVisible);

        window.Restore();
        UiThread.Pump();
        Assert.True(window.IsVisible);
        Assert.Equal(state, window.WindowState);
        window.Close();
    });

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

    private static FrameworkElement Show(Window window, int width, int height)
    {
        var root = (FrameworkElement)window.Content;
        root.Width = width;
        root.Height = height;
        window.SizeToContent = SizeToContent.WidthAndHeight;
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Left = -20000;
        window.Top = 0;
        window.ShowActivated = false;
        window.ShowInTaskbar = false;
        window.Show();
        UiThread.Pump();
        return root;
    }

    private static void Check(string theme, Action test) => UiThread.Run(() =>
    {
        UiThread.UseTheme(theme);
        using var errors = new BindingErrors();
        test();
        Assert.Empty(errors.Messages);
    });

    private static void Save(Window window, FrameworkElement root, string name)
    {
        if (string.IsNullOrEmpty(Screenshots))
        {
            return;
        }

        var size = new Size(root.ActualWidth + root.Margin.Left + root.Margin.Right, root.ActualHeight + root.Margin.Top + root.Margin.Bottom);
        var picture = new DrawingVisual();
        using (var context = picture.RenderOpen())
        {
            context.DrawRectangle((Brush)window.FindResource("SolidBackgroundFillColorBaseBrush"), null, new Rect(size));
            context.DrawRectangle(
                new VisualBrush(root)
                {
                    ViewboxUnits = BrushMappingMode.Absolute,
                    // Die Koordinaten des Pinsels enthalten den Versatz durch den Rand.
                    Viewbox = new Rect((Point)VisualTreeHelper.GetOffset(root), root.RenderSize),
                },
                null, new Rect(root.Margin.Left, root.Margin.Top, root.ActualWidth, root.ActualHeight));
        }

        var bitmap = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(picture);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(Screenshots);
        using var file = File.Create(Path.Combine(Screenshots, name + ".png"));
        encoder.Save(file);
    }

    private sealed class BindingErrors : TraceListener, IDisposable
    {
        public List<string> Messages { get; } = [];

        public BindingErrors()
        {
            PresentationTraceSources.DataBindingSource.Listeners.Add(this);
            PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Warning;
        }

        public override void Write(string? message)
        {
        }

        public override void WriteLine(string? message) => Messages.Add(message ?? "");

        protected override void Dispose(bool disposing)
        {
            PresentationTraceSources.DataBindingSource.Listeners.Remove(this);
            base.Dispose(disposing);
        }
    }
}
