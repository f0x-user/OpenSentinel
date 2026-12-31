using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenSentinel.Core.Configuration;
using OpenSentinel.ETW;
using OpenSentinel.Service;
using OpenSentinel.Storage;

namespace OpenSentinel.IntegrationTests;

/// <summary>Eigener Datenordner und eigene Sitzungsnamen: Tests schreiben nie nach ProgramData.</summary>
internal sealed class TestEnvironment : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("OpenSentinel-").FullName;

    public TestEnvironment()
    {
        var id = Guid.NewGuid().ToString("N")[..8];
        SessionNames = new TraceSessionNames(
            $"OpenSentinel-Test-Core-{id}",
            $"OpenSentinel-Test-System-{id}",
            $"OpenSentinel-Test-Volume-{id}",
            $"OpenSentinel-Test-Registry-{id}",
            $"OpenSentinel-Test-Inventory-{id}",
            $"OpenSentinel-Test-Network-{id}",
            $"OpenSentinel-Test-Modules-{id}");
    }

    public TraceSessionNames SessionNames { get; }

    public string DataDirectory => Path.Combine(_root, "daten");

    public IHost BuildHost(params string[] args) => ServiceHost.Build(
        [$"--OpenSentinel:Storage:DataDirectory={DataDirectory}", .. args],
        services => services.AddSingleton(SessionNames));

    public IHost BuildHost(AnalysisSources analysis) => ServiceHost.Build(
        [$"--OpenSentinel:Storage:DataDirectory={DataDirectory}"],
        services => services.AddSingleton(SessionNames).AddSingleton(analysis));

    public ProcessStore OpenStore() => new(DataDirectory, new StorageOptions(), TimeProvider.System);

    public static void StopSession(string name)
    {
        using var session = TraceEventSession.GetActiveSession(name);
        session?.Stop(noThrow: true);
    }

    public void Dispose()
    {
        // Falls ein Test abbricht, bleiben keine Sitzungen zurück.
        if (Environment.IsPrivilegedProcess)
        {
            foreach (var name in new[]
            {
                SessionNames.CoreSession, SessionNames.SystemSession, SessionNames.FileSession,
                SessionNames.RegistrySession, SessionNames.InventorySession, SessionNames.NetworkSession,
                SessionNames.ModuleSession,
            })
            {
                StopSession(name);
            }
        }

        Directory.Delete(_root, recursive: true);
    }
}
