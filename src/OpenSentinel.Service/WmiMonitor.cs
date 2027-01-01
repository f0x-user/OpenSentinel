using Microsoft.Extensions.Options;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Network;

namespace OpenSentinel.Service;

/// <summary>
/// WMI-Abfragen nach Computerdaten. Nur für die Verhaltensanalyse, ohne sie läuft keine Sitzung. Es gibt keinen
/// Bestand: Frühere Abfragen fehlen.
/// </summary>
internal sealed class WmiMonitor(
    ActivityBuffer buffer,
    TraceSessionNames sessionNames,
    IOptions<AnalysisOptions> options,
    ILogger<WmiMonitor> logger)
    : ActivityMonitor(buffer, GapSource.Wmi, logger)
{
    private readonly ActivityBuffer _buffer = buffer;
    private readonly ServiceIdentity _service = new("Winmgmt");

    /// <summary>Nur die Klasse, wenn sie Computerdaten liefert; der Abfragetext bleibt hier.</summary>
    internal static WmiAccess? Select(WmiOperation operation) =>
        SystemDataClassifier.QueriedClass(operation.Operation) is { } name
            ? new WmiAccess(operation.ProcessId, operation.ProcessCreatedUtc, operation.TimeUtc, name)
            : null;

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        options.Value.Enabled ? base.ExecuteAsync(stoppingToken) : StopLeftoverAsync(sessionNames.WmiSession, stoppingToken);

    protected override Pipeline CreatePipeline()
    {
        var session = new WmiTraceSession(sessionNames, _service.IsService, operation =>
        {
            if (Select(operation) is { } access)
            {
                Forward(_buffer.Wmi.Writer, access);
            }
        });
        return new Pipeline(session, () => 0, _ => { }, () => { }, () => 0);
    }
}
