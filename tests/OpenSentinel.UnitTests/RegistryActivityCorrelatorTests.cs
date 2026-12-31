using OpenSentinel.Core.Activity;
using OpenSentinel.ETW;
using OpenSentinel.RegistryMonitoring;

namespace OpenSentinel.UnitTests;

public class RegistryActivityCorrelatorTests
{
    private const string Base = @"\REGISTRY\MACHINE\SOFTWARE\Test";
    private static readonly DateTime T0 = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly List<RegistryAccessRecord> _records = [];
    private readonly RegistryActivityCorrelator _correlator;

    public RegistryActivityCorrelatorTests() => _correlator = new RegistryActivityCorrelator(_records.Add);

    [Fact]
    public void Paths_are_built_from_key_blocks()
    {
        Handle(RegistryOperation.KeyNamed, 1, Base);
        Handle(RegistryOperation.Open, 1, "Neu");
        Handle(RegistryOperation.Create, 0, @"\REGISTRY\USER\S-1-5-21\Software");
        Handle(RegistryOperation.Open, 1, "");
        Handle(RegistryOperation.SetValue, 1, "Wert");
        Handle(RegistryOperation.Delete, 1, "");

        Assert.Equal(
            [@"HKLM\SOFTWARE\Test\Neu", @"HKU\S-1-5-21\Software", @"HKLM\SOFTWARE\Test", @"HKLM\SOFTWARE\Test", @"HKLM\SOFTWARE\Test"],
            _records.Select(record => record.Path));
        Assert.Equal("Wert", _records[3].ValueName);
        Assert.Equal(new RegistryCounters { SetValues = 1 }, _records[3].Counters);
    }

    [Theory]
    [InlineData(@"\registry\machine\X", @"HKLM\X")]
    [InlineData(@"\REGISTRY\MACHINE", "HKLM")]
    [InlineData(@"\REGISTRY\MACHINES\X", @"\REGISTRY\MACHINES\X")]
    [InlineData(@"\REGISTRY\A\x", @"\REGISTRY\A\x")]
    public void Prefixes_are_shortened_at_path_boundaries(string path, string expected) =>
        Assert.Equal(expected, RegistryActivityCorrelator.Display(path));

    [Fact]
    public void Unknown_and_forgotten_key_blocks_are_marked()
    {
        Handle(RegistryOperation.KeyNamed, 1, Base);
        Handle(RegistryOperation.KeyForgotten, 1, Base);
        Handle(RegistryOperation.Open, 1, "Neu");
        Handle(RegistryOperation.SetValue, 2, "Wert");

        Assert.Equal([@"?\Neu", "?"], _records.Select(record => record.Path));
    }

    [Fact]
    public void Inventory_does_not_replace_newer_names()
    {
        Handle(RegistryOperation.KeyNamed, 1, Base);
        _correlator.AddInventory(1, @"\REGISTRY\MACHINE\Alt");
        _correlator.AddInventory(2, @"\REGISTRY\MACHINE\Alt");
        Handle(RegistryOperation.Delete, 1, "");
        Handle(RegistryOperation.Delete, 2, "");

        Assert.Equal([@"HKLM\SOFTWARE\Test", @"HKLM\Alt"], _records.Select(record => record.Path));
    }

    [Theory]
    [InlineData(RegistryOperation.SetValue, 0xC0000022u, 1, 0, 0, 0)]
    [InlineData(RegistryOperation.Open, 0xC0000034u, 0, 1, 0, 0)]
    [InlineData(RegistryOperation.Delete, 0xC0000121u, 0, 0, 1, 0)]
    [InlineData(RegistryOperation.ReadValue, 0x80000005u, 0, 0, 0, 1)]
    [InlineData(RegistryOperation.ReadValue, 0xC0000023u, 0, 0, 0, 1)]
    public void Failed_operations_do_not_count_as_done(
        RegistryOperation operation, uint status, int denied, int notFound, int failed, int read)
    {
        _correlator.Handle(new RegistryEvent(T0, 5, operation, status, 0, "x"));

        Assert.Equal(
            new RegistryCounters { Denied = denied, NotFound = notFound, Failed = failed, ReadValues = read },
            Assert.Single(_records).Counters);
    }

    [Fact]
    public void Full_table_evicts_the_oldest_key()
    {
        var correlator = new RegistryActivityCorrelator(_records.Add, maxKeys: 1);
        correlator.Handle(new RegistryEvent(T0, 5, RegistryOperation.KeyNamed, 0, 1, Base));
        correlator.Handle(new RegistryEvent(T0, 5, RegistryOperation.KeyNamed, 0, 2, Base));
        correlator.Handle(new RegistryEvent(T0, 5, RegistryOperation.Delete, 0, 1, ""));

        Assert.Equal(1, correlator.Evicted);
        Assert.Equal("?", Assert.Single(_records).Path);
    }

    private void Handle(RegistryOperation operation, ulong kcb, string name) =>
        _correlator.Handle(new RegistryEvent(T0, 5, operation, 0, kcb, name));
}
