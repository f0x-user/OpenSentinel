using Microsoft.Extensions.Options;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;

namespace OpenSentinel.Service;

/// <summary>
/// Geladene Bibliotheken außerhalb von Windows und den Programmordnern. Nur für die Verhaltensanalyse, ohne
/// sie läuft keine Sitzung. Es gibt keinen Bestand: Vor dem Start geladene Module fehlen.
/// </summary>
internal sealed class ModuleMonitor(
    ActivityBuffer buffer,
    TraceSessionNames sessionNames,
    IOptions<AnalysisOptions> options,
    ILogger<ModuleMonitor> logger)
    : ActivityMonitor(buffer, GapSource.Modules, logger)
{
    private readonly ActivityBuffer _buffer = buffer;
    private readonly DevicePathResolver _paths = new();
    private readonly AnalysisSettings _settings = new(
        Environment.ProcessId,
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        AnalysisPipeline.ProgramDirectories(),
        new HashSet<string>(),
        _ => false);

    /// <summary>Das Modul mit Laufwerkspfad, wenn es bewertet werden soll.</summary>
    internal static ModuleLoad? Select(ModuleLoad module, DevicePathResolver paths, AnalysisSettings settings)
    {
        // Zuerst das Billige: Die meisten Ereignisse enden hier oder beim Ordner.
        if (!module.Path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var path = paths.Resolve(module.Path);
        return ProgramClassifier.IsProtectedLocation(path, settings) ? null : module with { Path = path };
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        options.Value.Enabled ? base.ExecuteAsync(stoppingToken) : Task.CompletedTask;

    protected override Pipeline CreatePipeline()
    {
        // Nur der Verarbeitungsthread der Sitzung nutzt den Auflöser.
        var session = new ModuleTraceSession(sessionNames, module =>
        {
            if (Select(module, _paths, _settings) is { } selected)
            {
                Forward(_buffer.Modules.Writer, selected);
            }
        });
        return new Pipeline(session, () => 0, _ => { }, () => { }, () => 0);
    }
}
