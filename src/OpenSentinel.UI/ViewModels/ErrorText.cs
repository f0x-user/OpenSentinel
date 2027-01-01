using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Verständliche Texte zu Fehlern, mit Abhilfe. Liefert Schlüssel, damit ein Sprachwechsel sie neu bilden kann.</summary>
internal static class ErrorText
{
    public static string Title(ConnectionFailure failure) => failure switch
    {
        ConnectionFailure.NotRunning => "Error.NotRunningTitle",
        ConnectionFailure.AccessDenied => "Error.AccessDeniedTitle",
        ConnectionFailure.UntrustedServer => "Error.UntrustedTitle",
        _ => "Error.BrokenTitle",
    };

    public static string For(ConnectionFailure failure) => failure switch
    {
        ConnectionFailure.NotRunning => "Error.NotRunning",
        ConnectionFailure.AccessDenied => "Error.AccessDenied",
        ConnectionFailure.UntrustedServer => "Error.Untrusted",
        _ => "Error.Broken",
    };

    public static string For(PipeError error) => error switch
    {
        PipeError.NoData => "Error.NoData",
        PipeError.Timeout => "Error.Timeout",
        PipeError.NotFound => "Error.NotFound",
        PipeError.TooLarge => "Error.TooLarge",
        _ => "Error.Internal",
    };

    /// <summary>
    /// Ob der Fehler beim Fragen des Dienstes zu erwarten ist. Ein Abbruch ohne eigenen Wunsch gilt als
    /// überschrittene Antwortzeit.
    /// </summary>
    public static bool IsExpected(Exception exception, CancellationToken own = default) =>
        exception is ConnectionException or RequestException
        || (exception is OperationCanceledException && !own.IsCancellationRequested);

    public static string For(Exception exception) => exception switch
    {
        ConnectionException connection => For(connection.Failure),
        RequestException request => For(request.Error),
        OperationCanceledException => For(ConnectionFailure.Broken),
        _ => "Error.Unexpected",
    };
}
