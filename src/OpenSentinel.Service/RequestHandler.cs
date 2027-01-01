using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Beantwortet geprüfte Anfragen. Liest über eine eigene Verbindung und ändert nur Bestätigungen. Threadsicher.</summary>
internal sealed class RequestHandler(
    ActivityBuffer buffer,
    IOptions<StorageOptions> storage,
    IOptions<AnalysisOptions> analysis,
    IOptions<PacketCaptureOptions> capture)
{
    private static readonly TimeSpan QueryLimit = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan AcknowledgeLimit = TimeSpan.FromSeconds(10);

    private readonly DateTime _startedUtc = DateTime.UtcNow;

    private readonly string _version = typeof(RequestHandler).Assembly.GetName().Version?.ToString(3) ?? "";

    public async Task<PipeResponse> HandleAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return request switch
            {
                AcknowledgeRequest acknowledge => await AcknowledgeAsync(acknowledge, cancellationToken).ConfigureAwait(false),
                StatusRequest => Status(),
                _ when State() != MonitoringState.Running => new ErrorResponse(PipeError.NoData),
                _ => Read(request),
            };
        }
        // Auch wenn die Datenbank gerade erst angelegt wird.
        catch (StorageException)
        {
            return new ErrorResponse(PipeError.NoData);
        }
        catch (TimeoutException)
        {
            return new ErrorResponse(PipeError.Timeout);
        }
    }

    private MonitoringState State() =>
        !buffer.Ready.Task.IsCompletedSuccessfully ? buffer.StorageFailed ? MonitoringState.Unavailable : MonitoringState.Starting
        : buffer.Ready.Task.Result ? MonitoringState.Running
        : MonitoringState.Unavailable;

    private PipeResponse Read(PipeRequest request)
    {
        using var reader = Open();
        return request switch
        {
            ProcessesRequest => reader.ReadRunningProcesses(),
            ProcessDetailsRequest details => reader.ReadProcessDetails(details.Process) ?? NotFound,
            TimelineRequest timeline => reader.ReadTimeline(timeline),
            AlertsRequest => reader.ReadAlertSummaries(),
            AlertDetailsRequest alert => reader.ReadAlert(alert.Id) ?? NotFound,
            _ => new ErrorResponse(PipeError.Internal),
        };
    }

    private static PipeResponse NotFound => new ErrorResponse(PipeError.NotFound);

    private StatusResponse Status()
    {
        var state = State();
        var summary = new StorageSummary(0, 0, [], "", 0);
        if (state == MonitoringState.Running)
        {
            using var reader = Open();
            summary = reader.ReadSummary(DateTime.UtcNow);
        }

        return new StatusResponse(
            PipeProtocol.Version,
            _version,
            _startedUtc,
            state,
            [.. buffer.Running.OrderBy(source => source.Key).Select(source => new SourceStatus(source.Key, source.Value))],
            analysis.Value.Enabled,
            analysis.Value.AllowedSha256.Length,
            analysis.Value.ReportSignedSystemProfiling,
            capture.Value.Enabled,
            storage.Value.RetentionDays,
            summary.Bytes,
            storage.Value.MaxTotalSizeMB * 1024L * 1024L,
            summary.RunningProcesses,
            summary.GapsLastDay,
            summary.Alerts,
            summary.AlertsRevision,
            Environment.ProcessPath ?? "");
    }

    private async Task<PipeResponse> AcknowledgeAsync(AcknowledgeRequest request, CancellationToken cancellationToken)
    {
        var acknowledgement = new Acknowledgement(
            request.Id, request.Level, new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously));
        if (State() != MonitoringState.Running || !buffer.Acknowledgements.Writer.TryWrite(acknowledgement))
        {
            return new ErrorResponse(PipeError.NoData);
        }

        return new AcknowledgeResponse(
            await acknowledgement.Result.Task.WaitAsync(AcknowledgeLimit, cancellationToken).ConfigureAwait(false));
    }

    private HistoryReader Open() => new(DataDirectory.Resolve(storage.Value.DataDirectory), QueryLimit);
}
