using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public class DevicePathResolverTests
{
    private readonly Dictionary<char, string> _devices = new()
    {
        ['C'] = @"\Device\HarddiskVolume3",
        ['D'] = @"\Device\HarddiskVolume30",
    };

    private readonly Clock _clock = new();
    private int _queries;

    [Theory]
    [InlineData(@"\Device\HarddiskVolume3\Windows\cmd.exe", @"C:\Windows\cmd.exe")]
    [InlineData(@"\Device\HarddiskVolume30\a.exe", @"D:\a.exe")]
    [InlineData(@"\Device\HarddiskVolume31\a.exe", @"\Device\HarddiskVolume31\a.exe")]
    [InlineData("System", "System")]
    public void Matches_only_at_path_boundaries(string path, string expected) =>
        Assert.Equal(expected, Create().Resolve(path));

    [Fact]
    public void Mapping_is_reloaded_at_most_every_ten_seconds()
    {
        var resolver = Create();
        const string path = @"\Device\HarddiskVolume9\a.exe";
        resolver.Resolve(path);
        _devices['E'] = @"\Device\HarddiskVolume9";

        _clock.Seconds = 9;
        Assert.Equal(path, resolver.Resolve(path));
        Assert.Equal(26, _queries);

        _clock.Seconds = 10;
        Assert.Equal(@"E:\a.exe", resolver.Resolve(path));
    }

    [Fact]
    public void Real_system_drive_is_resolvable()
    {
        var system = Environment.SystemDirectory;
        var resolver = new DevicePathResolver();
        // Gegenprobe über den echten Gerätenamen des Systemlaufwerks.
        for (var volume = 1; volume < 40; volume++)
        {
            var candidate = $@"\Device\HarddiskVolume{volume}{system[2..]}";
            if (string.Equals(resolver.Resolve(candidate), system, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        Assert.Fail("Systemlaufwerk nicht gefunden.");
    }

    private DevicePathResolver Create() => new(
        letter =>
        {
            _queries++;
            return _devices.GetValueOrDefault(letter);
        },
        _clock);

    private sealed class Clock : TimeProvider
    {
        public long Seconds { get; set; }

        public override long TimestampFrequency => 1;

        public override long GetTimestamp() => Seconds;
    }
}
