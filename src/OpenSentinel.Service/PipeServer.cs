using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Messages;

namespace OpenSentinel.Service;

/// <summary>
/// Der Zugang der Oberfläche. Eine feste Zahl von Instanzen, jede bedient nacheinander einen Client. Kein Fehler
/// darin hält den Dienst an.
/// </summary>
internal sealed class PipeServer(
    PipeEndpoint endpoint, RequestHandler handler, IOptions<InterfaceOptions> options, ILogger<PipeServer> logger) : BackgroundService
{
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ReadLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan RejectionInterval = TimeSpan.FromMinutes(1);

    private readonly Lock _gate = new();
    private int _rejected;
    private long? _rejectionReported;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Value.AllowedUserSid.Length == 0)
        {
            ServiceLog.InterfaceDisabled(logger);
            return;
        }

        // Den Hinweis auf fehlende Rechte gibt der SentinelWorker aus.
        if (endpoint.RequiresPrivileges && !Environment.IsPrivilegedProcess)
        {
            return;
        }

        var user = new SecurityIdentifier(options.Value.AllowedUserSid);
        while (!stoppingToken.IsCancellationRequested)
        {
            var pipes = new NamedPipeServerStream[PipeEndpoint.MaxConnections];
            try
            {
                // Alle Instanzen bleiben bestehen und werden wiederverwendet, damit der Name nie frei wird.
                for (var i = 0; i < pipes.Length; i++)
                {
                    pipes[i] = endpoint.Create(user, first: i == 0);
                }

                ServiceLog.InterfaceStarted(logger);
                using var failure = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                await Task.WhenAll(Enumerable.Range(0, pipes.Length).Select(index => ServeAsync(pipes, index, user, failure))).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            // Ohne Oberfläche läuft die Überwachung weiter.
            catch (Exception exception)
            {
                ServiceLog.InterfaceFailed(logger, exception.Message, RetryDelay.TotalSeconds);
            }
            finally
            {
                // Bei einem Fehler beim Anlegen sind nicht alle Plätze belegt.
                foreach (var pipe in pipes.OfType<NamedPipeServerStream>())
                {
                    await pipe.DisposeAsync().ConfigureAwait(false);
                }
            }

            await Task.Delay(RetryDelay, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    // Ein unerwarteter Fehler einer Instanz beendet auch die anderen, danach werden alle neu angelegt.
    private async Task ServeAsync(NamedPipeServerStream[] pipes, int index, SecurityIdentifier user, CancellationTokenSource failure)
    {
        try
        {
            while (true)
            {
                var pipe = pipes[index];
                try
                {
                    await pipe.WaitForConnectionAsync(failure.Token).ConfigureAwait(false);
                    await ServeClientAsync(pipe, user, failure.Token).ConfigureAwait(false);
                }
                catch (InvalidDataException exception)
                {
                    Reject(exception.Message);
                }
                // Der Client hat getrennt oder eine Zeitgrenze überschritten.
                catch (Exception exception) when (exception is IOException
                    || (exception is OperationCanceledException && !failure.IsCancellationRequested))
                {
                }

                try
                {
                    pipe.Disconnect();
                }
                // War der Client vor der Annahme schon wieder weg, lässt sich die Instanz nicht weiter verwenden.
                // Die übrigen belegen den Namen, während sie ersetzt wird.
                catch (Exception exception) when (exception is InvalidOperationException or IOException)
                {
                    await pipe.DisposeAsync().ConfigureAwait(false);
                    pipes[index] = endpoint.Create(user, first: false);
                }
            }
        }
        catch
        {
            await failure.CancelAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task ServeClientAsync(NamedPipeServerStream pipe, SecurityIdentifier user, CancellationToken stoppingToken)
    {
        var verified = false;
        while (true)
        {
            var content = await Limited(
                ReadLimit, token => PipeProtocol.ReadFrameAsync(pipe, PipeProtocol.MaxRequestBytes, token), stoppingToken).ConfigureAwait(false);
            if (content is null)
            {
                return;
            }

            // Vor dem Auswerten: Von Fremden wird nur die Länge gelesen.
            if (!verified && !PipeEndpoint.IsUser(pipe, user))
            {
                Reject("Nicht der berechtigte Benutzer.");
                return;
            }

            verified = true;
            var response = await AnswerAsync(PipeProtocol.ParseRequest(content), stoppingToken).ConfigureAwait(false);
            await Limited(
                WriteLimit,
                async token =>
                {
                    await PipeProtocol.WriteFrameAsync(pipe, PipeProtocol.ToFrame(response), token).ConfigureAwait(false);
                    return true;
                },
                stoppingToken).ConfigureAwait(false);
        }
    }

    private async Task<PipeResponse> AnswerAsync(PipeRequest request, CancellationToken stoppingToken)
    {
        try
        {
            return await handler.HandleAsync(request, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // Nur die Art des Fehlers: Die Meldung könnte Pfade enthalten.
            ServiceLog.InterfaceError(logger, exception.GetType().Name);
            return new ErrorResponse(PipeError.Internal);
        }
    }

    private static async Task<T> Limited<T>(TimeSpan limit, Func<CancellationToken, Task<T>> action, CancellationToken stoppingToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        timeout.CancelAfter(limit);
        return await action(timeout.Token).ConfigureAwait(false);
    }

    // Höchstens einmal je Minute, sonst ließe sich das Ereignisprotokoll füllen.
    private void Reject(string reason)
    {
        int count;
        lock (_gate)
        {
            _rejected++;
            if (_rejectionReported is { } reported && TimeProvider.System.GetElapsedTime(reported) < RejectionInterval)
            {
                return;
            }

            _rejectionReported = TimeProvider.System.GetTimestamp();
            count = _rejected;
            _rejected = 0;
        }

        ServiceLog.InterfaceRejected(logger, count, reason);
    }
}
