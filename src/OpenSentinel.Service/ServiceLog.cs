namespace OpenSentinel.Service;

/// <summary>Protokollmeldungen des Dienstes mit festen Ereignisnummern.</summary>
internal static partial class ServiceLog
{
    [LoggerMessage(EventId = 1000, Level = LogLevel.Information, Message = "OpenSentinel {Version} gestartet.")]
    public static partial void Started(ILogger logger, string version);

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information, Message = "OpenSentinel beendet.")]
    public static partial void Stopped(ILogger logger);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "Diese Version enthält noch keine Überwachungsfunktionen.")]
    public static partial void NoMonitoring(ILogger logger);

    [LoggerMessage(EventId = 1100, Level = LogLevel.Warning, Message = "Keine Administratorrechte: Die systemweite Überwachung ist so nicht möglich. Bitte als Dienst oder als Administrator starten.")]
    public static partial void NotElevated(ILogger logger);

    [LoggerMessage(EventId = 1200, Level = LogLevel.Critical, Message = "Ungültige Konfiguration, OpenSentinel startet nicht:\n{Errors}")]
    public static partial void InvalidConfiguration(ILogger logger, string errors);
}
