using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class WmiActivityEventReaderTests
{
    private const string Operation = @"Start IWbemServices::ExecQuery - root\cimv2 : select * from Win32_Processor";
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Created = Time.AddMinutes(-1);

    private static byte[] Build(string operation = Operation, uint local = 1, ulong? created = null) => new EventBytes()
        .Text("{00000000-0000-0000-0000-000000000000}")
        .U32(7, 8)
        .Text(operation)
        .Text("RECHNER")
        .Text("rechner.example")
        .Text(@"RECHNER\a")
        .U32(4321)
        .U64(created ?? (ulong)Created.ToFileTimeUtc())
        .Text(@"\\.\root\cimv2")
        .U32(local)
        .ToArray();

    [Fact]
    public void Process_start_time_and_operation_are_read()
    {
        Assert.True(WmiActivityEventReader.TryRead(Build(), 0, Time, out var operation));

        Assert.Equal(new WmiOperation(4321, Created, Time, Operation, true), operation);
        Assert.DoesNotContain("select", operation.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Remote_operations_are_marked()
    {
        Assert.True(WmiActivityEventReader.TryRead(Build(local: 0), 0, Time, out var operation));

        Assert.False(operation.IsLocal);
    }

    [Fact]
    public void Every_truncation_is_rejected()
    {
        var data = Build();
        for (var length = 0; length < data.Length; length++)
        {
            Assert.False(WmiActivityEventReader.TryRead(data.AsSpan(0, length), 0, Time, out _), $"Länge {length}");
        }
    }

    [Fact]
    public void Unknown_version_is_rejected() => Assert.False(WmiActivityEventReader.TryRead(Build(), 1, Time, out _));

    [Fact]
    public void Impossible_start_time_is_rejected() =>
        Assert.False(WmiActivityEventReader.TryRead(Build(created: ulong.MaxValue), 0, Time, out _));

    [Fact]
    public void Overlong_operation_is_cut()
    {
        Assert.True(WmiActivityEventReader.TryRead(Build(new string('x', 20_000)), 0, Time, out var operation));

        Assert.Equal(WmiActivityEventReader.MaxOperation, operation.Operation.Length);
        Assert.Equal(4321, operation.ProcessId);
    }
}
