using Microsoft.Extensions.Logging.EventLog;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;

namespace OpenSentinel.Service;

/// <summary>Setzt den Dienst aus Konfiguration, Protokollierung und Komponenten zusammen.</summary>
public static class ServiceHost
{
    public const string ServiceName = "OpenSentinel";
    public const string ConfigurationFileName = "opensentinel.json";

    /// <param name="configure">Ersetzt einzelne Dienste, etwa die Sitzungsnamen in Tests.</param>
    public static IHost Build(string[] args, Action<IServiceCollection>? configure = null)
    {
        var builder = CreateBuilder(args);

        builder.Services.AddWindowsService(options => options.ServiceName = ServiceName);
        // Diese Quelle legt der Installer an und entfernt sie wieder; ohne Angabe hieße sie wie die Programmdatei.
        builder.Services.Configure<EventLogSettings>(settings => settings.SourceName = ServiceName);
        builder.Services.AddSingleton<IValidateOptions<StorageOptions>, StorageOptionsValidator>();
        builder.Services.AddOptions<StorageOptions>()
            // Schreibfehler in Schlüsselnamen sollen auffallen statt still den Standardwert zu verwenden.
            .Bind(builder.Configuration.GetSection(StorageOptions.SectionName), binder => binder.ErrorOnUnknownConfiguration = true)
            .ValidateOnStart();
        builder.Services.AddOptions<PacketCaptureOptions>()
            .Bind(builder.Configuration.GetSection(PacketCaptureOptions.SectionName), binder => binder.ErrorOnUnknownConfiguration = true)
            .ValidateOnStart();
        builder.Services.AddSingleton<IValidateOptions<AnalysisOptions>, AnalysisOptionsValidator>();
        builder.Services.AddOptions<AnalysisOptions>()
            .Bind(builder.Configuration.GetSection(AnalysisOptions.SectionName), binder => binder.ErrorOnUnknownConfiguration = true)
            .ValidateOnStart();
        builder.Services.AddSingleton<IValidateOptions<InterfaceOptions>, InterfaceOptionsValidator>();
        builder.Services.AddOptions<InterfaceOptions>()
            .Bind(builder.Configuration.GetSection(InterfaceOptions.SectionName), binder => binder.ErrorOnUnknownConfiguration = true)
            .ValidateOnStart();
        builder.Services.AddSingleton(new PipeEndpoint());
        builder.Services.AddSingleton<RequestHandler>();
        builder.Services.AddSingleton(new AnalysisSources());
        builder.Services.AddHostedService<SentinelWorker>();
        builder.Services.AddSingleton(new TraceSessionNames());
        builder.Services.AddSingleton<ISignatureVerifier, WinTrustSignatureVerifier>();
        builder.Services.AddSingleton<ActivityBuffer>();
        builder.Services.AddHostedService<ProcessMonitor>();
        // Nach der Prozessüberwachung: Der Host beendet in umgekehrter Reihenfolge, so wird noch alles verarbeitet.
        builder.Services.AddHostedService<FileMonitor>();
        builder.Services.AddHostedService<RegistryMonitor>();
        builder.Services.AddHostedService<NetworkMonitor>();
        builder.Services.AddHostedService<ModuleMonitor>();
        builder.Services.AddHostedService<WmiMonitor>();
        builder.Services.AddSingleton(new PacketCaptureSources());
        builder.Services.AddHostedService<PacketMonitor>();
        builder.Services.AddHostedService<PipeServer>();
        configure?.Invoke(builder.Services);

        return builder.Build();
    }

    /// <summary>Die Konfiguration, die auch Befehle ohne Host verwenden.</summary>
    internal static HostApplicationBuilder CreateBuilder(string[] args, string? folder = null)
    {
        // Das Programmverzeichnis ist fest vorgegeben: Sonst würde beim Konsolenstart
        // eine Konfiguration aus dem gerade aktuellen Ordner geladen.
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            ContentRootPath = folder ?? AppContext.BaseDirectory,
        });

        builder.Configuration.AddJsonFile(ConfigurationFileName, optional: false, reloadOnChange: false);
        builder.Configuration.AddCommandLine(args);
        return builder;
    }
}
