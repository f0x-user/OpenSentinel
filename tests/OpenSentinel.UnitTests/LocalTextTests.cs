using System.Globalization;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UnitTests;

public class LocalTextTests
{
    private static readonly CultureInfo English = Texts.Culture("en")!;

    private static LocalText Foreign(string text) => LocalText.Literal(text);

    // Die größte erlaubte Schachtelung, abwechselnd als Kennung und als Liste.
    private static LocalText Deepest()
    {
        var text = Foreign("innen");
        for (var level = 1; level < LocalText.MaxDepth; level++)
        {
            text = level % 2 == 0 ? LocalText.Of("step.renamed", text, Foreign("x")) : LocalText.List([text]);
        }

        return text;
    }

    public static TheoryData<string> Samples() =>
    [
        Foreign("Müller „Ä“ <x> \"y\"").ToStorage(),
        LocalText.Number(1_234_567).ToStorage(),
        LocalText.Of("indicator.AutostartChange").ToStorage(),
        LocalText.Of("step.renamed", LocalText.Of("indicator.HiddenCommand"), Foreign("powershell")).ToStorage(),
        LocalText.Sentences([LocalText.List([LocalText.Number(2), Foreign("a")]), LocalText.Empty]).ToStorage(),
        Deepest().ToStorage(),
    ];

    [Theory]
    [MemberData(nameof(Samples))]
    public void Rundlauf_ueber_die_Datenbankform(string stored)
    {
        var text = LocalText.FromStorage(stored);

        Assert.StartsWith("{", stored, StringComparison.Ordinal);
        Assert.Equal(stored, text.ToStorage());
        Assert.Equal(text, LocalText.FromStorage(text.ToStorage()));
        Assert.Equal(text.GetHashCode(), LocalText.FromStorage(stored).GetHashCode());
    }

    [Fact]
    public void Wertgleichheit_unterscheidet_Art_und_Werte()
    {
        Assert.True(LocalText.Of("step.renamed", Foreign("a")) == LocalText.Of("step.renamed", Foreign("a")));
        Assert.True(LocalText.Of("step.renamed", Foreign("a")) != LocalText.Of("step.renamed", Foreign("b")));
        Assert.NotEqual(Foreign("level.Low"), LocalText.Of("level.Low"));
        Assert.NotEqual(LocalText.List([Foreign("a")]), LocalText.Sentences([Foreign("a")]));
    }

    [Fact]
    public void Uebersetzt_erst_bei_der_Anzeige_mit_der_uebergebenen_Kultur()
    {
        var text = LocalText.Of("timeline.bytesRead", LocalText.Number(1500));

        Assert.Equal("1.500 Bytes gelesen", text.Render(Texts.German));
        Assert.Contains("1,500", text.Render(English), StringComparison.Ordinal);
        Assert.NotEqual(text.Render(Texts.German), text.Render(English));
    }

    [Theory]
    [InlineData("Ereignisse verloren.")]
    [InlineData("")]
    [InlineData("{0}")]
    [InlineData("{kein JSON")]
    [InlineData("{\"k\":5}")]
    [InlineData("{\"k\":\"level.Low\",\"z\":1}")]
    [InlineData("{\"t\":\"a\"} Rest")]
    [InlineData("[1]")]
    [InlineData("{\"t\":\"\\ud800\"}")]
    public void Alter_oder_defekter_Bestand_erscheint_unveraendert(string stored) =>
        Assert.Equal(stored, LocalText.FromStorage(stored).Render(Texts.German));

    [Fact]
    public void Zu_tiefes_JSON_wirft_nicht()
    {
        var stored = string.Concat(Enumerable.Repeat("{\"l\":[", 40)) + string.Concat(Enumerable.Repeat("]}", 40));

        Assert.Equal(stored, LocalText.FromStorage(stored).Render(Texts.German));
        Assert.Throws<ArgumentException>(() => LocalText.List([Deepest()]));
    }

    [Theory]
    [InlineData("{0}")]
    [InlineData("level.Low")]
    [InlineData("{\"k\":\"level.Low\"}")]
    public void Fremdtext_ist_nie_Vorlage_oder_Kennung(string foreign)
    {
        var text = LocalText.Of("step.renamed", Foreign(foreign), Foreign(foreign));

        foreach (var culture in new[] { Texts.German, English })
        {
            var rendered = LocalText.FromStorage(text.ToStorage()).Render(culture);
            Assert.Equal(2, rendered.Split(foreign).Length - 1);
            Assert.Equal(foreign, LocalText.FromStorage(Foreign(foreign).ToStorage()).Render(culture));
        }
    }

    [Theory]
    [InlineData("{\"k\":\"gibt.es.nicht\"}", "gibt.es.nicht")]
    [InlineData("{\"k\":\"gibt.es.nicht\",\"a\":[\"x\"]}", "gibt.es.nicht (x)")]
    [InlineData("{\"k\":\"step.renamed\"}", "step.renamed")]
    public void Unbekannte_Kennung_oder_fehlende_Werte_zeigen_etwas_Lesbares(string stored, string part)
    {
        var rendered = LocalText.FromStorage(stored).Render(Texts.German);

        // Bei fehlenden Werten bleibt die Vorlage stehen.
        Assert.NotEmpty(rendered);
        if (!part.StartsWith("step.", StringComparison.Ordinal))
        {
            Assert.Equal(part, rendered);
        }
    }

    [Fact]
    public void Kuerzen_trifft_nur_woertliche_Texte()
    {
        var text = LocalText.Of("step.renamed", LocalText.Of("indicator.HiddenCommand"), Foreign(new string('x', 50))).Shorten(10);

        Assert.Equal("indicator.HiddenCommand", text.Items[0].Value);
        Assert.Equal(10, text.Items[1].Value.Length);
    }

    [Fact]
    public void Die_tiefste_Nachricht_passt_durch_die_Pipe()
    {
        var details = SampleData.Details(SampleData.Alert(1, RiskLevel.Critical).Id);
        var step = details.Alert.Steps[0] with { Text = Deepest() };
        PipeResponse alert = details with
        {
            Alert = details.Alert with { Steps = [step], Reason = Deepest(), Caveats = [Deepest()] },
        };
        PipeResponse timeline = new TimelineResponse(
            [SampleData.Timeline().Entries[0] with { Action = Deepest(), Target = Deepest(), Detail = Deepest() }], false);

        var answered = Assert.IsType<AlertDetailsResponse>(PipeProtocol.ParseResponse(PipeProtocol.ToFrame(alert).AsSpan(4)));
        var listed = Assert.IsType<TimelineResponse>(PipeProtocol.ParseResponse(PipeProtocol.ToFrame(timeline).AsSpan(4)));

        Assert.Equal((Deepest(), Deepest()), (answered.Alert.Steps[0].Text, answered.Alert.Caveats[0]));
        Assert.Equal(Deepest(), listed.Entries[0].Detail);
    }

    [Fact]
    public void Eine_Luecke_ist_vom_Dienst_her_sprachneutral()
    {
        var gap = new MonitoringGap(SampleData.Now, GapKind.EventsLost, 1, LocalText.Of("gap.inventoryTimeout"));

        Assert.NotEqual(gap.Text.Render(Texts.German), gap.Text.Render(English));
        Assert.DoesNotContain(gap.Text.Render(Texts.German), gap.Text.ToStorage(), StringComparison.Ordinal);
    }
}
