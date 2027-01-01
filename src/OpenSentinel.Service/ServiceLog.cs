using OpenSentinel.Core.Processes;

namespace OpenSentinel.Service;

/// <summary>Protokollmeldungen des Dienstes mit festen Ereignisnummern.</summary>
internal static partial class ServiceLog
{
    [LoggerMessage(EventId = 1000, Level = LogLevel.Information, Message = "OpenSentinel {Version} gestartet.")]
    public static partial void Started(ILogger logger, string version);

    [LoggerMessage(EventId = 1001, Level = LogLevel.Information, Message = "OpenSentinel beendet.")]
    public static partial void Stopped(ILogger logger);

    [LoggerMessage(EventId = 1100, Level = LogLevel.Warning, Message = "Keine Administratorrechte: Die systemweite Überwachung ist so nicht möglich. Bitte als Dienst oder als Administrator starten.")]
    public static partial void NotElevated(ILogger logger);

    [LoggerMessage(EventId = 1200, Level = LogLevel.Critical, Message = "Ungültige Konfiguration, OpenSentinel startet nicht:\n{Errors}")]
    public static partial void InvalidConfiguration(ILogger logger, string errors);

    [LoggerMessage(EventId = 1300, Level = LogLevel.Information, Message = "Prozessüberwachung gestartet, {Count} laufende Prozesse erfasst.")]
    public static partial void MonitoringStarted(ILogger logger, int count);

    [LoggerMessage(EventId = 1301, Level = LogLevel.Warning, Message = "Überwachungslücke ({Kind}, Anzahl {Count}): {Text}")]
    public static partial void MonitoringGap(ILogger logger, GapKind kind, long count, string text);

    [LoggerMessage(EventId = 1302, Level = LogLevel.Error, Message = "ETW-Sitzung unerwartet beendet ({Reason}). Neustart in {Seconds} s.")]
    public static partial void SessionEnded(ILogger logger, string reason, double seconds);

    [LoggerMessage(EventId = 1303, Level = LogLevel.Information, Message = "ETW-Sitzungen neu gestartet.")]
    public static partial void SessionRestarted(ILogger logger);

    [LoggerMessage(EventId = 1304, Level = LogLevel.Error, Message = "ETW-Sitzung kann nicht gestartet werden ({Reason}). Neuer Versuch in {Seconds} s.")]
    public static partial void SessionStartFailed(ILogger logger, string reason, double seconds);

    [LoggerMessage(EventId = 1305, Level = LogLevel.Warning, Message = "Kommandozeilen sind nicht verfügbar, die übrige Überwachung läuft weiter: {Reason}")]
    public static partial void CommandLinesUnavailable(ILogger logger, string reason);

    [LoggerMessage(EventId = 1306, Level = LogLevel.Error, Message = "Speicherfehler, die Daten werden vorerst zurückgehalten: {Reason}")]
    public static partial void StorageError(ILogger logger, string reason);

    [LoggerMessage(EventId = 1307, Level = LogLevel.Critical, Message = "Speicher nicht verfügbar, es findet keine Überwachung statt. Neuer Versuch alle {Seconds} s: {Reason}")]
    public static partial void StorageUnavailable(ILogger logger, double seconds, string reason);

    [LoggerMessage(EventId = 1311, Level = LogLevel.Information, Message = "Speicher wieder verfügbar, die Überwachung beginnt.")]
    public static partial void StorageAvailable(ILogger logger);

    [LoggerMessage(EventId = 1312, Level = LogLevel.Critical, Message = "Die Datenbank war beschädigt und wurde beiseitegestellt. Eine neue ist angelegt, frühere Einträge und Warnungen fehlen darin.")]
    public static partial void DatabaseReplaced(ILogger logger);

    [LoggerMessage(EventId = 1308, Level = LogLevel.Error, Message = "{Count} nicht speicherbare Datensätze wurden verworfen.")]
    public static partial void DataDiscarded(ILogger logger, int count);

    [LoggerMessage(EventId = 1309, Level = LogLevel.Warning, Message = "Die Verhaltensanalyse brauchte {Milliseconds} ms je Auswertung.")]
    public static partial void SlowAnalysis(ILogger logger, long milliseconds);

    [LoggerMessage(EventId = 1310, Level = LogLevel.Error, Message = "Die Speicherbereinigung ist gescheitert und wird wiederholt, die Größengrenze kann vorübergehend überschritten werden: {Reason}")]
    public static partial void MaintenanceFailed(ILogger logger, string reason);

    // Das Protokoll können auch normale Benutzer lesen: keine Pfade, Ziele oder Programmnamen.
    [LoggerMessage(EventId = 1600, Message = "Warnung ({Stufe}): {Title}. Kennung {Id}. Einzelheiten mit „OpenSentinel.Service.exe alerts“ als Administrator.")]
    public static partial void AlertRaised(ILogger logger, LogLevel level, string stufe, string title, Guid id);

    [LoggerMessage(EventId = 1601, Level = LogLevel.Information, Message = "Warnung zurückgenommen: {Title}. Kennung {Id}.")]
    public static partial void AlertWithdrawn(ILogger logger, string title, Guid id);

    [LoggerMessage(EventId = 1602, Level = LogLevel.Warning, Message = "Die Verhaltensanalyse ist ausgeschaltet, es entstehen keine Warnungen.")]
    public static partial void AnalysisDisabled(ILogger logger);

    [LoggerMessage(EventId = 1603, Level = LogLevel.Warning, Message = "Verhaltensanalyse: {Count} Programme sind per Prüfsumme als vertraut eingetragen.")]
    public static partial void AllowedPrograms(ILogger logger, int count);

    [LoggerMessage(EventId = 1604, Level = LogLevel.Information, Message = "Warnung über die Oberfläche als gesehen bestätigt. Kennung {Id}.")]
    public static partial void AlertAcknowledged(ILogger logger, Guid id);

    [LoggerMessage(EventId = 1700, Level = LogLevel.Information, Message = "Zugang für die Oberfläche geöffnet.")]
    public static partial void InterfaceStarted(ILogger logger);

    [LoggerMessage(EventId = 1701, Level = LogLevel.Warning, Message = "Kein Zugang für die Oberfläche: „OpenSentinel:Interface:AllowedUserSid“ ist leer.")]
    public static partial void InterfaceDisabled(ILogger logger);

    [LoggerMessage(EventId = 1702, Level = LogLevel.Error, Message = "Zugang für die Oberfläche kann nicht geöffnet werden ({Reason}). Neuer Versuch in {Seconds} s.")]
    public static partial void InterfaceFailed(ILogger logger, string reason, double seconds);

    [LoggerMessage(EventId = 1703, Level = LogLevel.Warning, Message = "Oberfläche: {Count} Verbindungen abgewiesen, zuletzt: {Reason}")]
    public static partial void InterfaceRejected(ILogger logger, int count, string reason);

    [LoggerMessage(EventId = 1704, Level = LogLevel.Error, Message = "Oberfläche: Eine Anfrage konnte nicht beantwortet werden ({Reason}).")]
    public static partial void InterfaceError(ILogger logger, string reason);

    [LoggerMessage(EventId = 1800, Level = LogLevel.Warning, Message = "Einstellung seit dem letzten Start geändert: {Name}.")]
    public static partial void ConfigurationChanged(ILogger logger, string name);

    [LoggerMessage(EventId = 1400, Level = LogLevel.Information, Message = "Überwachung gestartet: {Source}.")]
    public static partial void ActivityMonitoringStarted(ILogger logger, GapSource source);

    [LoggerMessage(EventId = 1401, Level = LogLevel.Error, Message = "ETW-Sitzung der Überwachung {Source} kann nicht gestartet werden ({Reason}). Neuer Versuch in {Seconds} s.")]
    public static partial void ActivitySessionStartFailed(ILogger logger, GapSource source, string reason, double seconds);
}
