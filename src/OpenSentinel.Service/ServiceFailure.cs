using System.ServiceProcess;

namespace OpenSentinel.Service;

/// <summary>
/// Scheitert eine Komponente unerwartet, beendet .NET den Dienst geordnet und mit Code 0. Für Windows wäre das ein
/// gewolltes Ende, und die Überwachung bliebe aus. Mit einem Fehlercode startet Windows den Dienst neu.
/// </summary>
internal sealed class ServiceFailure
{
    public ServiceFailure(IHost host)
    {
        // Danach gibt der Host seine Dienste frei.
        var components = host.Services.GetServices<IHostedService>().OfType<BackgroundService>().ToArray();
        var lifetime = host.Services.GetRequiredService<IHostLifetime>();
        host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.Register(() =>
        {
            Occurred = components.Any(component => component.ExecuteTask is { IsFaulted: true });
            if (Occurred && lifetime is ServiceBase service)
            {
                service.ExitCode = 1;
            }
        });
    }

    public bool Occurred { get; private set; }
}
