using System.Diagnostics.CodeAnalysis;
using static OpenSentinel.ETW.EventData;

namespace OpenSentinel.ETW;

/// <summary>
/// Liest die Nutzdaten der klassischen Registry-Ereignisse ab Version 2 roh, weil
/// <c>RegistryTraceData.Status</c> von TraceEvent immer 0 liefert.
/// </summary>
public static class KernelRegistryEventReader
{
    /// <summary>Operation zum Opcode-Namen; <see langword="null"/> für nicht ausgewertete Ereignisse.</summary>
    public static RegistryOperation? OperationFor(string opcodeName) => opcodeName switch
    {
        "KCBCreate" or "KCBRundownBegin" or "KCBRundownEnd" => RegistryOperation.KeyNamed,
        "KCBDelete" => RegistryOperation.KeyForgotten,
        "Open" => RegistryOperation.Open,
        "Create" => RegistryOperation.Create,
        "Delete" => RegistryOperation.Delete,
        "SetValue" => RegistryOperation.SetValue,
        "DeleteValue" => RegistryOperation.DeleteValue,
        "QueryValue" => RegistryOperation.ReadValue,
        _ => null,
    };

    public static bool TryRead(
        RegistryOperation operation,
        int version,
        ReadOnlySpan<byte> data,
        DateTime timestampUtc,
        int processId,
        [NotNullWhen(true)] out RegistryEvent? result)
    {
        result = null;
        // InitialTime (8), Status (4), Index (4), KCB (8), Name.
        if (version < 2 || !TryReadString(data, 24, out var name))
        {
            return false;
        }

        result = new RegistryEvent(timestampUtc, processId, operation, ReadUInt32(data, 8), ReadUInt64(data, 16), name);
        return true;
    }
}
