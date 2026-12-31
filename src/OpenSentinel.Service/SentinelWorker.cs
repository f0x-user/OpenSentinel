namespace OpenSentinel.Service;

/// <summary>Meldet Start, Ende und fehlende Rechte. Die Überwachung folgt ab Phase 2.</summary>
internal sealed class SentinelWorker(ILogger<SentinelWorker> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        var version = typeof(SentinelWorker).Assembly.GetName().Version?.ToString(3) ?? "unbekannt";
        ServiceLog.Started(logger, version);
        ServiceLog.NoMonitoring(logger);

        if (!Environment.IsPrivilegedProcess)
        {
            ServiceLog.NotElevated(logger);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        ServiceLog.Stopped(logger);
        return Task.CompletedTask;
    }
}
