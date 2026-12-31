using OpenSentinel.ETW;

namespace OpenSentinel.UnitTests;

public class KernelRegistryEventReaderTests
{
    private static readonly DateTime Time = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private static byte[] Build(string name) =>
        new EventBytes().U64(123).U32(0xC0000034, 1).U64(0xABC).Text(name).ToArray();

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public void Event_is_read(int version)
    {
        Assert.True(KernelRegistryEventReader.TryRead(RegistryOperation.SetValue, version, Build("Wert"), Time, 7, out var result));

        Assert.Equal(new RegistryEvent(Time, 7, RegistryOperation.SetValue, 0xC0000034, 0xABC, "Wert"), result);
    }

    [Fact]
    public void Every_truncated_length_and_older_versions_are_rejected()
    {
        var data = Build("Wert");

        for (var length = 0; length < data.Length; length++)
        {
            Assert.False(KernelRegistryEventReader.TryRead(RegistryOperation.Open, 2, data.AsSpan(0, length), Time, 7, out _));
        }

        Assert.False(KernelRegistryEventReader.TryRead(RegistryOperation.Open, 1, data, Time, 7, out _));
    }

    [Theory]
    [InlineData("KCBCreate", RegistryOperation.KeyNamed)]
    [InlineData("KCBRundownBegin", RegistryOperation.KeyNamed)]
    [InlineData("KCBRundownEnd", RegistryOperation.KeyNamed)]
    [InlineData("KCBDelete", RegistryOperation.KeyForgotten)]
    [InlineData("Open", RegistryOperation.Open)]
    [InlineData("Create", RegistryOperation.Create)]
    [InlineData("Delete", RegistryOperation.Delete)]
    [InlineData("SetValue", RegistryOperation.SetValue)]
    [InlineData("DeleteValue", RegistryOperation.DeleteValue)]
    [InlineData("QueryValue", RegistryOperation.ReadValue)]
    public void Evaluated_opcodes_are_mapped(string opcode, RegistryOperation expected) =>
        Assert.Equal(expected, KernelRegistryEventReader.OperationFor(opcode));

    [Theory]
    [InlineData("Close")]
    [InlineData("Query")]
    [InlineData("EnumerateKey")]
    public void Other_opcodes_are_ignored(string opcode) => Assert.Null(KernelRegistryEventReader.OperationFor(opcode));
}
