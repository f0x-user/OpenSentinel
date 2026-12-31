using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Processes;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

public class ModuleMonitorTests
{
    private static readonly AnalysisSettings Settings =
        new(0, @"C:\Windows", [@"C:\Program Files"], new HashSet<string>(), _ => false);

    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private static ModuleLoad? Select(string path) => ModuleMonitor.Select(
        new ModuleLoad(1, Time, path),
        new DevicePathResolver(letter => letter == 'C' ? @"\Device\HarddiskVolume3" : null, TimeProvider.System),
        Settings);

    [Theory]
    [InlineData(@"\Device\HarddiskVolume3\Users\a\version.dll", @"C:\Users\a\version.dll")]
    [InlineData(@"\Device\HarddiskVolume3\WindowsOld\x.DLL", @"C:\WindowsOld\x.DLL")]
    [InlineData(@"\Device\HarddiskVolume3\WINDOWS\Temp\x.dll", @"C:\WINDOWS\Temp\x.dll")]
    [InlineData(@"\Device\HarddiskVolume3\Users\a\daten.dat", @"C:\Users\a\daten.dat")]
    [InlineData(@"\Device\HarddiskVolume9\x.dll", @"\Device\HarddiskVolume9\x.dll")]
    public void Libraries_elsewhere_are_kept_with_drive_paths(string path, string expected) =>
        Assert.Equal(new ModuleLoad(1, Time, expected), Select(path));

    [Theory]
    [InlineData(@"\Device\HarddiskVolume3\Windows\System32\version.dll")]
    [InlineData(@"\Device\HarddiskVolume3\Program Files\x\x.dll")]
    public void Windows_and_program_folders_are_dropped(string path) => Assert.Null(Select(path));
}
