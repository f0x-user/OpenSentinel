using System.Runtime.InteropServices;
using System.Text;

namespace OpenSentinel.TestProgram;

/// <summary>
/// Schreibt als gewöhnlicher Benutzerprozess ein Ereignis 3020 (Version 2) unter der Kennung des
/// DNS-Client-Providers. So könnte jedes Programm Antworten vortäuschen.
/// </summary>
internal static unsafe partial class FakeDnsEvent
{
    public static int Write(string name, uint clientProcessId)
    {
        using var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, Encoding.Unicode))
        {
            writer.Write(Encoding.Unicode.GetBytes(name + "\0"));
            // Typ A, Netz, Schnittstelle, Status.
            writer.Write(1u);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(Encoding.Unicode.GetBytes("203.0.113.5;\0"));
            writer.Write(clientProcessId);
            writer.Write(0ul);
        }

        var payload = buffer.ToArray();
        var provider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        var error = EventRegister(&provider, 0, 0, out var handle);
        if (error != 0)
        {
            return (int)error;
        }

        fixed (byte* data = payload)
        {
            var descriptor = new EventDescriptor { Id = 3020, Version = 2, Level = 4 };
            var content = new EventData { Pointer = (ulong)data, Size = (uint)payload.Length };
            error = EventWrite(handle, &descriptor, 1, &content);
        }

        var unregistered = EventUnregister(handle);
        return (int)(error != 0 ? error : unregistered);
    }

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint EventRegister(Guid* provider, nint callback, nint context, out ulong handle);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint EventWrite(ulong handle, EventDescriptor* descriptor, uint count, EventData* data);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint EventUnregister(ulong handle);

    // EVENT_DESCRIPTOR
    [StructLayout(LayoutKind.Sequential)]
    private struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    // EVENT_DATA_DESCRIPTOR
    [StructLayout(LayoutKind.Sequential)]
    private struct EventData
    {
        public ulong Pointer;
        public uint Size;
        public uint Reserved;
    }
}
