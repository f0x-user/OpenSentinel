using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Verständliche Texte zu Fehlern, mit Abhilfe.</summary>
internal static class ErrorText
{
    public static string Title(ConnectionFailure failure) => failure switch
    {
        ConnectionFailure.NotRunning => "Keine Verbindung zum Dienst",
        ConnectionFailure.AccessDenied => "Zugriff verweigert",
        ConnectionFailure.UntrustedServer => "Sicherheitswarnung: falscher Dienst",
        _ => "Verbindung abgebrochen",
    };

    public static string For(ConnectionFailure failure) => failure switch
    {
        ConnectionFailure.NotRunning =>
            "Der Dienst läuft nicht, läuft ohne Administratorrechte oder der Zugang ist nicht eingerichtet. "
            + "Ein Administrator startet den Dienst und trägt Ihre Kennung unter OpenSentinel:Interface:AllowedUserSid ein.",
        ConnectionFailure.AccessDenied =>
            "Dieses Konto ist nicht eingetragen. Ein Administrator trägt Ihre Kennung unter "
            + "OpenSentinel:Interface:AllowedUserSid ein und startet den Dienst neu.",
        ConnectionFailure.UntrustedServer =>
            "Ein anderes Programm gibt sich als OpenSentinel-Dienst aus. Seine Angaben werden nicht angezeigt. "
            + "Prüfen Sie mit einem Administrator, welche Programme auf diesem Rechner laufen.",
        _ => "Die Verbindung zum Dienst wurde abgebrochen. Es wird automatisch neu versucht.",
    };

    public static string For(PipeError error) => error switch
    {
        PipeError.NoData => "Der Dienst hat noch keine Daten oder kann nicht speichern.",
        PipeError.Timeout => "Die Abfrage dauerte zu lange. Zeitraum oder Filter eingrenzen.",
        PipeError.NotFound => "Der Eintrag ist nicht mehr vorhanden.",
        PipeError.TooLarge => "Die Antwort wäre zu groß. Zeitraum oder Filter eingrenzen.",
        _ => "Im Dienst ist ein Fehler aufgetreten. Einzelheiten stehen in seinem Protokoll.",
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
        _ => "Unerwarteter Fehler in der Oberfläche.",
    };
}
