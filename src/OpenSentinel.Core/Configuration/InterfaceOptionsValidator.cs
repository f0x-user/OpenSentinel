using System.Security.Principal;
using Microsoft.Extensions.Options;

namespace OpenSentinel.Core.Configuration;

/// <summary>Lässt nur die SID eines lokalen, Domänen- oder Entra-Kontos zu, keine allgemeinen Gruppen wie „Jeder“.</summary>
public sealed class InterfaceOptionsValidator : IValidateOptions<InterfaceOptions>
{
    public ValidateOptionsResult Validate(string? name, InterfaceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.AllowedUserSid is "" || IsAccount(options.AllowedUserSid)
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                $"{InterfaceOptions.SectionName}:{nameof(options.AllowedUserSid)} muss leer oder die SID eines Benutzerkontos sein (Ausgabe von „whoami /user“), ist aber „{options.AllowedUserSid}“.");
    }

    private static bool IsAccount(string? value)
    {
        if (value is null
            || (!value.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !value.StartsWith("S-1-12-1-", StringComparison.Ordinal)))
        {
            return false;
        }

        try
        {
            var sid = new SecurityIdentifier(value);
            // Beide Arten bestehen aus fünf Teilwerten; mit weniger wäre es eine Domäne.
            return sid.Value == value && value.Count(c => c == '-') == 7;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
