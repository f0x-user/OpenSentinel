using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UnitTests;

public class DisplayTextTests
{
    [Theory]
    [InlineData(0x000D)]
    [InlineData(0x0000)]
    [InlineData(0x202E)]
    [InlineData(0xD800)]
    public void Clean_ersetzt_gefaehrliche_Zeichen(int codePoint) =>
        Assert.Equal("a�b", DisplayText.Clean("a" + (char)codePoint + "b"));

    [Fact]
    public void Clean_laesst_gueltigen_Text_stehen() => Assert.Equal("Müller € 😀", DisplayText.Clean("Müller € 😀"));

    [Fact]
    public void Jede_Stufe_Sicherheit_und_Aussage_hat_ein_eigenes_Wort()
    {
        Assert.Equal(["Information", "Niedrig", "Mittel", "Hoch", "Kritisch"],
            Enum.GetValues<RiskLevel>().Select(level => DisplayText.Level(level, Texts.German)));
        Assert.Equal(["Niedrig", "Mittel", "Hoch"],
            Enum.GetValues<Confidence>().Select(confidence => DisplayText.Certainty(confidence, Texts.German)));
        Assert.Equal(["Beobachtet", "Abgeleitet", "Hypothese"],
            Enum.GetValues<StatementKind>().Select(kind => DisplayText.Statement(kind, Texts.German)));
        var english = Texts.Culture("en")!;
        Assert.Equal(5, Enum.GetValues<RiskLevel>().Select(level => DisplayText.Level(level, english)).Distinct().Count());
        Assert.Equal("1.5 MB", DisplayText.Bytes(1_572_864, english));
    }

    [Theory]
    [InlineData(0L, "0 B")]
    [InlineData(1023L, "1.023 B")]
    [InlineData(1024L, "1 KB")]
    [InlineData(1_572_864L, "1,5 MB")]
    [InlineData(2_147_483_648L, "2 GB")]
    [InlineData(5_497_558_138_880L, "5.120 GB")]
    public void Bytes_in_Schritten_von_1024(long bytes, string expected) => Assert.Equal(expected, DisplayText.Bytes(bytes, Texts.German));
}
