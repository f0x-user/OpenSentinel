namespace OpenSentinel.ETW;

public enum RegistryOperation
{
    /// <summary>Name eines Schlüsselblocks (KCB) wird bekannt.</summary>
    KeyNamed,
    KeyForgotten,
    Open,
    Create,
    Delete,
    SetValue,
    DeleteValue,
    ReadValue,
}

/// <summary>
/// Registry-Ereignis der klassischen Quelle. Die Bedeutung von <see cref="Name"/> hängt von der Operation
/// ab: voller Pfad, relativer Pfad zum Schlüssel <see cref="Kcb"/> oder Wertname.
/// </summary>
public sealed record RegistryEvent(
    DateTime TimestampUtc, int ProcessId, RegistryOperation Operation, uint Status, ulong Kcb, string Name);
