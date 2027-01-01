using OpenSentinel.Core.Configuration;

namespace OpenSentinel.UnitTests;

public class AnalysisOptionsValidatorTests
{
    private const string Hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private static bool IsValid(params string[] hashes) =>
        new AnalysisOptionsValidator().Validate(null, new AnalysisOptions { AllowedSha256 = hashes }).Succeeded;

    [Fact]
    public void Defaults_enable_the_analysis_without_exceptions()
    {
        var options = new AnalysisOptions();

        Assert.True(options.Enabled);
        Assert.Empty(options.AllowedSha256);
        Assert.False(options.ReportSignedSystemProfiling);
        Assert.True(IsValid());
    }

    [Fact]
    public void Complete_hashes_in_any_case_are_accepted() => Assert.True(IsValid(Hash, Hash.ToUpperInvariant()));

    [Theory]
    [InlineData("")]
    [InlineData("ab")]
    [InlineData(" ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a")]
    [InlineData("ga7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    [InlineData(Hash + "0")]
    public void Anything_else_is_rejected(string hash) => Assert.False(IsValid(Hash, hash));
}
