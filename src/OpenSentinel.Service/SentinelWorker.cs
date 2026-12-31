using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;

namespace OpenSentinel.Service;

/// <summary>Meldet Start, Ende und fehlende Rechte. Überwacht wird im <see cref="ProcessMonitor"/>.</summary>
internal sealed class SentinelWorker(IOptions<AnalysisOptions> analysis, ILogger<SentinelWorker> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        var version = typeof(SentinelWorker).Assembly.GetName().Version?.ToString(3) ?? "unbekannt";
        ServiceLog.Started(logger, version);

        if (!Environment.IsPrivilegedProcess)
        {
            ServiceLog.NotElevated(logger);
        }

        // Was die Warnungen abschwächt, soll sichtbar sein.
        if (!analysis.Value.Enabled)
        {
            ServiceLog.AnalysisDisabled(logger);
        }
        else if (analysis.Value.AllowedSha256.Length > 0)
        {
            ServiceLog.AllowedPrograms(logger, analysis.Value.AllowedSha256.Length);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        ServiceLog.Stopped(logger);
        return Task.CompletedTask;
    }
}
