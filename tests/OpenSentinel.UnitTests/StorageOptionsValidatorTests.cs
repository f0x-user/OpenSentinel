using OpenSentinel.Core.Configuration;

namespace OpenSentinel.UnitTests;

public class StorageOptionsValidatorTests
{
    private readonly StorageOptionsValidator _validator = new();

    [Fact]
    public void Defaults_match_specification_and_are_valid()
    {
        var options = new StorageOptions();

        Assert.Equal(7, options.RetentionDays);
        Assert.Equal(24, options.PacketCaptureRetentionHours);
        Assert.Equal(1024, options.MaxTotalSizeMB);
        Assert.Equal(50, options.MaxLogFileSizeMB);
        Assert.True(_validator.Validate(null, options).Succeeded);
    }

    [Theory]
    [InlineData(1, 1, 100, 1)]
    [InlineData(365, 24, 102_400, 1024)]
    [InlineData(7, 24, 100, 100)]
    public void Limits_are_inclusive(int days, int hours, int total, int file) =>
        Assert.True(_validator.Validate(null, Create(days, hours, total, file)).Succeeded);

    [Theory]
    [InlineData(0, 24, 1024, 50, nameof(StorageOptions.RetentionDays))]
    [InlineData(366, 24, 1024, 50, nameof(StorageOptions.RetentionDays))]
    [InlineData(7, 0, 1024, 50, nameof(StorageOptions.PacketCaptureRetentionHours))]
    [InlineData(7, 25, 1024, 50, nameof(StorageOptions.PacketCaptureRetentionHours))]
    [InlineData(7, 24, 99, 50, nameof(StorageOptions.MaxTotalSizeMB))]
    [InlineData(7, 24, 102_401, 50, nameof(StorageOptions.MaxTotalSizeMB))]
    [InlineData(7, 24, 1024, 0, nameof(StorageOptions.MaxLogFileSizeMB))]
    [InlineData(7, 24, 2048, 1025, nameof(StorageOptions.MaxLogFileSizeMB))]
    [InlineData(7, 24, 100, 101, nameof(StorageOptions.MaxLogFileSizeMB))]
    public void Invalid_value_is_reported_by_name(int days, int hours, int total, int file, string expectedName)
    {
        var result = _validator.Validate(null, Create(days, hours, total, file));

        var failure = Assert.Single(result.Failures!);
        Assert.Contains(expectedName, failure, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"C:\Daten\OpenSentinel")]
    public void Empty_or_local_data_directory_is_accepted(string directory) =>
        Assert.True(_validator.Validate(null, new StorageOptions { DataDirectory = directory }).Succeeded);

    [Theory]
    [InlineData("relativ")]
    [InlineData("C:ohne-Trennzeichen")]
    [InlineData(@"\ohne\Laufwerk")]
    [InlineData(@"\\server\freigabe")]
    [InlineData("//server/freigabe")]
    [InlineData(@"\\?\C:\Daten")]
    public void Relative_or_network_data_directory_is_rejected(string directory)
    {
        var result = _validator.Validate(null, new StorageOptions { DataDirectory = directory });

        Assert.Contains(nameof(StorageOptions.DataDirectory), Assert.Single(result.Failures!), StringComparison.Ordinal);
    }

    [Fact]
    public void All_errors_are_reported_together() =>
        Assert.Equal(4, _validator.Validate(null, Create(0, 0, 0, 0)).Failures!.Count());

    private static StorageOptions Create(int days, int hours, int total, int file) => new()
    {
        RetentionDays = days,
        PacketCaptureRetentionHours = hours,
        MaxTotalSizeMB = total,
        MaxLogFileSizeMB = file,
    };
}
