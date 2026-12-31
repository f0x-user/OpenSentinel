using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.FileSystem;
using OpenSentinel.RegistryMonitoring;
using OpenSentinel.Service;

namespace OpenSentinel.IntegrationTests;

public class ActivityAggregatorTests
{
    private const int Own = 1;
    private static readonly DateTime T0 = new(2026, 5, 1, 12, 0, 30, DateTimeKind.Utc);
    private static readonly DateTime Minute = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly ActivityAggregator _aggregator = new(Own, [@"C:\Windows", @"C:\ProgramData\Microsoft"]);

    [Fact]
    public void Accesses_are_added_per_process_path_attribution_and_minute()
    {
        Add(File(2, @"D:\a", new FileCounters { Writes = 1, BytesWritten = 5 }));
        Add(File(2, @"d:\A", new FileCounters { Writes = 1, BytesWritten = 7 }));
        Add(File(2, @"D:\a", new FileCounters { Writes = 1 }) with { FirstUtc = T0.AddMinutes(1) });
        Add(File(3, @"D:\a", new FileCounters { Writes = 1 }));
        _aggregator.Add(File(2, @"D:\a", new FileCounters { Writes = 1 }), null, AttributionQuality.Inferred, FileCategory.Other);

        var rows = _aggregator.Take().Files;

        Assert.Equal(4, rows.Count);
        var first = Assert.Single(rows, row => row.Counters.BytesWritten > 0);
        Assert.Equal((2L, 12L, Minute), (first.Counters.Writes, first.Counters.BytesWritten, first.Key.MinuteUtc));
        Assert.Equal(0, _aggregator.Count);
    }

    [Theory]
    [InlineData(@"C:\Windows\a.dll", true)]
    [InlineData(@"c:\programdata\microsoft\a", true)]
    [InlineData(@"C:\WindowsAlt\a.dll", false)]
    [InlineData(@"C:\ProgramData\a", false)]
    [InlineData("", false)]
    public void Reading_in_system_directories_only_goes_into_the_summary(string path, bool summary)
    {
        Add(File(2, path, new FileCounters { Opens = 1, Reads = 1, BytesRead = 3 }));

        var row = Assert.Single(_aggregator.Take().Files);

        Assert.Equal((summary, summary ? "" : path, 3L), (row.Key.IsSummary, row.Key.Path, row.Counters.BytesRead));
    }

    [Fact]
    public void Reading_credentials_is_stored_individually_even_in_system_directories()
    {
        var record = File(2, @"C:\Windows\System32\config\SAM", new FileCounters { Opens = 1 });
        _aggregator.Add(record, null, AttributionQuality.Exact, FileCategory.Credential);

        Assert.False(Assert.Single(_aggregator.Take().Files).Key.IsSummary);
    }

    [Fact]
    public void Changes_are_stored_individually_even_in_system_directories()
    {
        Add(File(2, @"C:\Windows\a", new FileCounters { Denied = 1 }));
        Add(File(2, @"C:\Windows\b", new FileCounters { Deletes = 1 }));

        Assert.All(_aggregator.Take().Files, row => Assert.False(row.Key.IsSummary));
    }

    [Fact]
    public void Own_accesses_and_missing_files_share_one_summary_row()
    {
        Add(File(Own, @"D:\db", new FileCounters { Writes = 1 }));
        Add(File(Own, @"D:\db-wal", new FileCounters { Writes = 1 }));
        Add(File(2, "", new FileCounters { NotFound = 4 }));
        Add(File(2, @"C:\Windows\a", new FileCounters { Opens = 1 }));
        _aggregator.Add(Registry(Own, new RegistryCounters { SetValues = 1 }), null, AttributionQuality.Exact, RegistryCategory.Other);

        var (files, registry) = _aggregator.Take();

        Assert.Equal(2, files.Count);
        Assert.All(files, row => Assert.True(row.Key.IsSummary && row.Key.Path.Length == 0));
        Assert.Equal(2, files.Single(row => row.Key.ProcessId == Own).Counters.Writes);
        Assert.Equal((4L, 1L), (files[1].Counters.NotFound, files[1].Counters.Opens));
        Assert.True(Assert.Single(registry).Key.IsSummary);
    }

    [Theory]
    [InlineData(RegistryCategory.Other, true)]
    [InlineData(RegistryCategory.Autostart, false)]
    public void Registry_reads_are_individual_only_in_watched_categories(RegistryCategory category, bool summary)
    {
        _aggregator.Add(Registry(2, new RegistryCounters { ReadValues = 1 }), null, AttributionQuality.Exact, category);
        _aggregator.Add(Registry(2, new RegistryCounters { SetValues = 1 }), null, AttributionQuality.Exact, category);

        var rows = _aggregator.Take().Registry;

        Assert.Equal(summary ? 2 : 1, rows.Count);
        Assert.Equal(summary, rows.Any(row => row.Key.IsSummary));
    }

    private void Add(FileAccessRecord record) =>
        _aggregator.Add(record, null, AttributionQuality.Exact, FileCategory.Other);

    private static FileAccessRecord File(int processId, string path, FileCounters counters) =>
        new(processId, T0, T0, path, "", counters, AttributionQuality.Exact);

    private static RegistryAccessRecord Registry(int processId, RegistryCounters counters) =>
        new(processId, T0, @"HKLM\a", "Wert", counters);
}
