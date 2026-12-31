using Microsoft.Extensions.Options;

namespace OpenSentinel.Core.Configuration;

/// <summary>Prüft die Speichergrenzen und meldet alle Fehler auf einmal.</summary>
public sealed class StorageOptionsValidator : IValidateOptions<StorageOptions>
{
    public ValidateOptionsResult Validate(string? name, StorageOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = new List<string>();
        CheckRange(errors, nameof(options.RetentionDays), options.RetentionDays, 1, 365);
        CheckRange(errors, nameof(options.PacketCaptureRetentionHours), options.PacketCaptureRetentionHours, 1, 24);
        CheckRange(errors, nameof(options.MaxTotalSizeMB), options.MaxTotalSizeMB, 100, 102_400);
        CheckRange(errors, nameof(options.MaxLogFileSizeMB), options.MaxLogFileSizeMB, 1, 1024);

        if (options.MaxLogFileSizeMB > options.MaxTotalSizeMB)
        {
            errors.Add($"{StorageOptions.SectionName}:{nameof(options.MaxLogFileSizeMB)} darf nicht größer als {nameof(options.MaxTotalSizeMB)} sein.");
        }

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static void CheckRange(List<string> errors, string name, int value, int min, int max)
    {
        if (value < min || value > max)
        {
            errors.Add($"{StorageOptions.SectionName}:{name} muss zwischen {min} und {max} liegen, ist aber {value}.");
        }
    }
}
