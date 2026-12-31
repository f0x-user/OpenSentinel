using System.Diagnostics;
using OpenSentinel.Core.Processes;
using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public class RunningImageTests
{
    [Fact]
    public void Running_process_matches_only_with_its_creation_time_and_path()
    {
        using var current = Process.GetCurrentProcess();
        var key = new ProcessKey(current.Id, current.StartTime.ToUniversalTime());
        var path = Environment.ProcessPath!;

        Assert.True(RunningImage.Matches(key, path));
        Assert.True(RunningImage.Matches(key, path.ToUpperInvariant()));
        Assert.False(RunningImage.Matches(key, path + ".alt"));
        Assert.False(RunningImage.Matches(key with { CreatedUtc = key.CreatedUtc.AddTicks(1) }, path));
    }

    [Fact]
    public async Task Ended_process_does_not_match()
    {
        var path = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var process = Process.Start(new ProcessStartInfo(path, ["/c", "exit"]) { CreateNoWindow = true })!;
        var key = new ProcessKey(process.Id, process.StartTime.ToUniversalTime());

        await process.WaitForExitAsync(TestContext.Current.CancellationToken);

        Assert.False(RunningImage.Matches(key, path));
    }
}
