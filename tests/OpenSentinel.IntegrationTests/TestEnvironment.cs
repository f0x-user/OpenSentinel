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
        SessionNames = new TraceSessionNames($"OpenSentinel-Test-Core-{id}", $"OpenSentinel-Test-System-{id}");
    }

    public TraceSessionNames SessionNames { get; }

    public string DataDirectory => Path.Combine(_root, "daten");

    public IHost BuildHost(params string[] args) => ServiceHost.Build(
        [$"--OpenSentinel:Storage:DataDirectory={DataDirectory}", .. args],
        services => services.AddSingleton(SessionNames));

    public ProcessStore OpenStore() => new(DataDirectory, new StorageOptions(), TimeProvider.System);

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
