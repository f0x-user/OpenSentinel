using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using OpenSentinel.Core.Messages;

namespace OpenSentinel.UI.Connection;

public enum ConnectionFailure
{
    /// <summary>Der Dienst läuft nicht oder die Pipe ist ausgeschaltet.</summary>
    NotRunning,

    /// <summary>Dieser Benutzer ist nicht eingetragen.</summary>
    AccessDenied,

    /// <summary>Die Pipe gehört weder SYSTEM noch den Administratoren.</summary>
    UntrustedServer,

    /// <summary>Verbindung abgebrochen, Zeit überschritten oder Antwort unverständlich.</summary>
    Broken,
}

/// <summary>Der Dienst ist nicht erreichbar oder nicht vertrauenswürdig.</summary>
public sealed class ConnectionException(ConnectionFailure failure, Exception? inner = null)
    : Exception(failure.ToString(), inner)
{
    public ConnectionFailure Failure { get; } = failure;
}

/// <summary>Der Dienst hat die Anfrage mit einem Fehler beantwortet.</summary>
public sealed class RequestException(PipeError error) : Exception(error.ToString())
{
    public PipeError Error { get; } = error;
}

public interface ISentinelClient
{
    /// <exception cref="ConnectionException">Dienst nicht erreichbar oder nicht vertrauenswürdig.</exception>
    /// <exception cref="RequestException">Der Dienst konnte die Anfrage nicht beantworten.</exception>
    Task<T> SendAsync<T>(PipeRequest request, CancellationToken cancellationToken = default)
        where T : PipeResponse;
}

/// <summary>
/// Verbindung zum Dienst. Stellt sie bei Bedarf her, prüft vor der ersten Nachricht den Besitzer der Pipe und
/// sendet eine Anfrage nach der anderen. Threadsicher.
/// </summary>
public sealed class SentinelClient : ISentinelClient, IDisposable
{
    private static readonly TimeSpan ConnectLimit = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan AnswerLimit = TimeSpan.FromSeconds(20);

    private readonly string _pipeName;
    private readonly Func<SecurityIdentifier, bool> _isTrustedOwner;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private NamedPipeClientStream? _pipe;

    public SentinelClient()
        : this(PipeProtocol.PipeName, IsPrivileged)
    {
    }

    /// <summary>Für Tests ohne Administratorrechte: eigener Name und eigene Prüfung des Besitzers.</summary>
    internal SentinelClient(string pipeName, Func<SecurityIdentifier, bool> isTrustedOwner)
    {
        _pipeName = pipeName;
        _isTrustedOwner = isTrustedOwner;
    }

    public async Task<T> SendAsync<T>(PipeRequest request, CancellationToken cancellationToken = default)
        where T : PipeResponse
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(AnswerLimit);

            // Eine schon länger offene Verbindung kann der Dienst inzwischen geschlossen haben: einmal neu verbinden.
            var reused = _pipe is not null;
            PipeResponse response;
            try
            {
                response = await ExchangeAsync(request, timeout.Token).ConfigureAwait(false);
            }
            catch (ConnectionException exception) when (reused && exception.Failure == ConnectionFailure.Broken
                && !timeout.IsCancellationRequested)
            {
                response = await ExchangeAsync(request, timeout.Token).ConfigureAwait(false);
            }

            return response switch
            {
                T expected => expected,
                ErrorResponse error => throw new RequestException(error.Error),
                _ => throw Broken(null),
            };
        }
        // Nicht der Aufrufer hat abgebrochen, sondern die Zeitgrenze.
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw Broken(exception);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        Close();
        _gate.Dispose();
    }

    internal static bool IsPrivileged(SecurityIdentifier owner) =>
        owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);

    private async Task<PipeResponse> ExchangeAsync(PipeRequest request, CancellationToken cancellationToken)
    {
        try
        {
            _pipe ??= await ConnectAsync(cancellationToken).ConfigureAwait(false);
            await PipeProtocol.WriteFrameAsync(_pipe, PipeProtocol.ToFrame(request), cancellationToken).ConfigureAwait(false);
            var content = await PipeProtocol.ReadFrameAsync(_pipe, PipeProtocol.MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            return content is null ? throw Broken(null) : PipeProtocol.ParseResponse(content);
        }
        catch (Exception exception)
        {
            // Nach einem Abbruch könnte sonst die alte Antwort zur nächsten Anfrage passen.
            Close();
            if (exception is IOException or InvalidDataException or ObjectDisposedException or InvalidOperationException)
            {
                throw Broken(exception);
            }

            throw;
        }
    }

    private async Task<NamedPipeClientStream> ConnectAsync(CancellationToken cancellationToken)
    {
        // Identification: Der Dienst darf feststellen, wer sich verbindet, aber nicht in dessen Namen handeln.
        var pipe = new NamedPipeClientStream(
            ".", _pipeName, PipeAccessRights.ReadWrite, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification,
            HandleInheritability.None);
        try
        {
            await pipe.ConnectAsync(ConnectLimit, cancellationToken).ConfigureAwait(false);
            if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !_isTrustedOwner(owner))
            {
                throw new ConnectionException(ConnectionFailure.UntrustedServer);
            }

            return pipe;
        }
        catch (Exception exception)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw exception switch
            {
                TimeoutException => new ConnectionException(ConnectionFailure.NotRunning, exception),
                UnauthorizedAccessException => new ConnectionException(ConnectionFailure.AccessDenied, exception),
                _ => exception,
            };
        }
    }

    private void Close()
    {
        _pipe?.Dispose();
        _pipe = null;
    }

    private static ConnectionException Broken(Exception? inner) => new(ConnectionFailure.Broken, inner);
}
