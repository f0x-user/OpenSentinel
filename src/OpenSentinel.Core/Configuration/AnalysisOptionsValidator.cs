using Microsoft.Extensions.Options;

namespace OpenSentinel.Core.Configuration;

/// <summary>Jede Ausnahme muss ein vollständiger SHA-256 sein.</summary>
public sealed class AnalysisOptionsValidator : IValidateOptions<AnalysisOptions>
{
    public ValidateOptionsResult Validate(string? name, AnalysisOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = options.AllowedSha256
            .Where(hash => hash is not { Length: 64 } || !hash.All(char.IsAsciiHexDigit))
            .Select(hash => $"{AnalysisOptions.SectionName}:{nameof(options.AllowedSha256)} erwartet je Eintrag genau 64 Hexzeichen, nicht „{hash}“.")
            .ToArray();
        return errors.Length == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
