using System.Globalization;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UnitTests;

public class AlertTextTests
{
    private static LocalText L(string text) => LocalText.Literal(text);

    private static string German(Alert alert) => AlertText.Format(alert, Texts.German);

    private static Alert Sample(string foreign) => new(
        Guid.NewGuid(), Scenario.T0, Scenario.T0, Scenario.At(60), RiskLevel.Critical, Confidence.Medium, 100, L("Titel"),
        new ProcessKey(42, Scenario.T0), "C:\\" + foreign + ".exe", L("Grund"),
        [
            new(Scenario.T0, StatementKind.Observation, IndicatorKind.ManyPersonalFiles, 20, new ProcessKey(42, Scenario.T0),
                foreign, L("Gelesen."), ["D:\\" + foreign], 25, null, null, AttributionQuality.Exact),
            new(Scenario.T0, StatementKind.Inference, IndicatorKind.UploadAfterRead, 30, null, "p", L("Gesendet."), [], 0,
                "host" + foreign, 1234567, AttributionQuality.Exact),
            new(Scenario.T0, StatementKind.Hypothesis, null, 0, null, "p", L("Vermutlich."), [], 0, null, null, AttributionQuality.Exact),
        ],
        [L("Hinweis eins")], 3);

    [Fact]
    public void Enthaelt_alle_Angaben()
    {
        var text = German(Sample("name"));
        var time = Scenario.T0.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.GetCultureInfo("de-DE"));

        foreach (var expected in new[]
        {
            "Titel", "Stufe: Kritisch (100 Punkte)", "Sicherheit der Einschätzung: Mittel", @"C:\name.exe (PID 42)",
            "Zeitraum: " + time, "Wiederholungen: 3", "Begründung: Grund", "1. " + time, "[Beobachtet] Gelesen.",
            "[Abgeleitet] Gesendet.", "[Hypothese] Vermutlich.", @"Dateien (insgesamt 25): D:\name", "Ziel: hostname",
            "Bytes: 1.234.567", "Einschränkungen:", "- Hinweis eins",
        })
        {
            Assert.Contains(expected, text, StringComparison.Ordinal);
        }
    }

    // Die Zeichen als Codepunkte, damit auch einzelne Surrogate den Testnamen nicht zerstören.
    [Theory]
    [InlineData(0x000A)]
    [InlineData(0x001B)]
    [InlineData(0x202E)] // Schreibrichtung umkehren
    [InlineData(0x2066)]
    [InlineData(0x2028)]
    [InlineData(0x2029)]
    [InlineData(0xD800)]
    [InlineData(0xDC00)]
    [InlineData(0xE0001)] // unsichtbares Format-Zeichen außerhalb der BMP
    public void Ersetzt_gefaehrliche_Zeichen(int codePoint)
    {
        var character = codePoint > 0xFFFF ? char.ConvertFromUtf32(codePoint) : ((char)codePoint).ToString();

        var text = German(Sample("a" + character + "b"));

        Assert.Contains("a�b", text, StringComparison.Ordinal);
        Assert.DoesNotContain("a" + character + "b", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Laesst_gueltige_Zeichen_stehen() =>
        Assert.Contains("ä€😀", German(Sample("ä€😀")), StringComparison.Ordinal);

    [Theory]
    [InlineData("de", "Programm: PID 4001 (unbekannt)")]
    [InlineData("en", "Program: PID 4001 (unknown)")]
    public void Nennt_die_Prozess_ID_eines_unbekannten_Programms_nur_einmal(string language, string expected)
    {
        var key = new ProcessKey(4001, Scenario.T0);
        var unnamed = DisplayText.UnnamedProgram(4001);
        var alert = Sample("x") with
        {
            Process = key,
            Program = unnamed,
            Steps = [new(Scenario.T0, StatementKind.Observation, null, 0, key, unnamed, L("Gestartet."), [], 0, null, null, AttributionQuality.Exact)],
        };

        var lines = AlertText.Format(alert, Texts.Culture(language)!).Split('\n').Where(line => line.Contains("PID", StringComparison.Ordinal));

        Assert.Equal([expected, "   " + expected], lines);
    }
}
