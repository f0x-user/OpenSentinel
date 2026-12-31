using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;

namespace OpenSentinel.IntegrationTests;

[Collection("ETW")]
public sealed class ServiceHostTests : IDisposable
{
    private readonly TestEnvironment _environment = new();

    public void Dispose() => _environment.Dispose();

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Host_starts_and_stops_with_shipped_configuration()
    {
        using var host = _environment.BuildHost();

        await host.StartAsync(Token);
        await host.StopAsync(Token);
    }

    [Fact]
    public async Task Without_elevation_no_data_is_created()
    {
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Gilt nur ohne Administratorrechte.");
        using var host = _environment.BuildHost();

        await host.StartAsync(Token);
        await host.StopAsync(Token);

        Assert.False(Directory.Exists(_environment.DataDirectory));
    }

    [Fact]
    public void Configuration_values_reach_the_options()
    {
        using var host = _environment.BuildHost("--OpenSentinel:Storage:RetentionDays=30");

        Assert.Equal(30, host.Services.GetRequiredService<IOptions<StorageOptions>>().Value.RetentionDays);
    }

    [Fact]
    public async Task Misspelled_key_prevents_start()
    {
        using var host = _environment.BuildHost("--OpenSentinel:Storage:RetentionDay=30");

        var exception = await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync(Token));
        Assert.Contains("RetentionDay", exception.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--OpenSentinel:Storage:RetentionDays=0", "RetentionDays")]
    [InlineData("--OpenSentinel:Storage:RetentionDays=abc", "RetentionDays")]
    [InlineData("--OpenSentinel:Storage:RetentionDay=30", "RetentionDay")]
    public async Task Process_exits_with_code_1_and_names_the_invalid_setting(string argument, string expected)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "OpenSentinel.Service.exe"), [argument])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));

        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);

            Assert.Equal(1, process.ExitCode);
            Assert.Contains(expected, await output + await error, StringComparison.Ordinal);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }
        }
    }
}
