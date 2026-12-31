using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenSentinel.Network;

/// <summary>
/// Erkennt einen Windows-Dienst an seiner PID. Sie wird höchstens 5 Sekunden zwischengespeichert und
/// bei Abweichung höchstens einmal je Sekunde neu erfragt. Läuft der Dienst nicht, gilt keine PID. Nicht threadsicher.
/// </summary>
public sealed partial class ServiceIdentity(Func<int?> query, TimeProvider time)
{
    private const uint ScManagerConnect = 0x1;
    private const uint ServiceQueryStatus = 0x4;
    private static readonly TimeSpan QueryInterval = TimeSpan.FromSeconds(1);

    // Endet der Dienst, könnte ein anderer Prozess seine PID erhalten.
    private static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(5);

    private int? _processId;
    private long? _queried;

    public ServiceIdentity(string serviceName)
        : this(() => QueryProcessId(serviceName), TimeProvider.System)
    {
    }

    public bool IsService(int processId)
    {
        var maxAge = processId == _processId ? MaxAge : QueryInterval;
        if (_queried is not { } last || time.GetElapsedTime(last) >= maxAge)
        {
            _queried = time.GetTimestamp();
            _processId = query();
        }

        return processId == _processId;
    }

    /// <summary>PID eines laufenden Dienstes, nur mit Leserechten erfragt; sonst <see langword="null"/>.</summary>
    public static int? QueryProcessId(string serviceName)
    {
        using var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager.IsInvalid)
        {
            return null;
        }

        using var service = OpenService(manager, serviceName, ServiceQueryStatus);
        // SERVICE_STATUS_PROCESS besteht aus neun DWORDs; das achte ist die PID, 0 ohne laufenden Prozess.
        var status = new uint[9];
        return !service.IsInvalid
            && QueryServiceStatusEx(service, 0, status, status.Length * sizeof(uint), out _)
            && status[7] != 0
                ? (int)status[7]
                : null;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ServiceHandle OpenSCManager(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ServiceHandle OpenService(ServiceHandle manager, string name, uint access);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatusEx(ServiceHandle service, int level, [Out] uint[] buffer, int size, out int needed);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint handle);

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }
}
