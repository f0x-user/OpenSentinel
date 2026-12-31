using OpenSentinel.Core.Configuration;

namespace OpenSentinel.UnitTests;

public class InterfaceOptionsValidatorTests
{
    [Theory]
    [InlineData("", true)]
    [InlineData("S-1-5-21-1-2-3-1001", true)]
    [InlineData("S-1-12-1-1-2-3-4", true)]
    [InlineData("S-1-1-0", false)]
    [InlineData("S-1-5-32-545", false)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-21-1-2-3", false)]
    [InlineData("S-1-5-21-1-2-3-x", false)]
    [InlineData("s-1-5-21-1-2-3-1001", false)]
    [InlineData("name", false)]
    [InlineData(" ", false)]
    [InlineData(null, false)]
    public void Only_accounts_are_allowed(string? sid, bool isValid) =>
        Assert.Equal(isValid, new InterfaceOptionsValidator().Validate(null, new InterfaceOptions { AllowedUserSid = sid! }).Succeeded);
}
