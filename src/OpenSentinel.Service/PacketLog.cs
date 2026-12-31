namespace OpenSentinel.Service;

/// <summary>Protokollmeldungen des Paketmitschnitts.</summary>
internal static partial class PacketLog
{
    [LoggerMessage(EventId = 1500, Level = LogLevel.Information, Message = "Paketmitschnitt gestartet, Adapter: {Count}.")]
    public static partial void Started(ILogger logger, int count);

    [LoggerMessage(EventId = 1501, Level = LogLevel.Information, Message = "Paketmitschnitt beendet: {Reason}")]
    public static partial void Stopped(ILogger logger, string reason);

    [LoggerMessage(EventId = 1502, Level = LogLevel.Warning, Message = "Paketmitschnitt ist eingeschaltet, aber Npcap ist nicht installiert oder nicht ladbar. Alles andere läuft weiter.")]
    public static partial void NpcapMissing(ILogger logger);

    [LoggerMessage(EventId = 1503, Level = LogLevel.Error, Message = "Paketmitschnitt kann nicht starten ({Reason}). Neuer Versuch in {Seconds} s.")]
    public static partial void StartFailed(ILogger logger, string reason, double seconds);

    [LoggerMessage(EventId = 1504, Level = LogLevel.Warning, Message = "Adapter kann nicht mitgeschnitten werden: {Reason}")]
    public static partial void AdapterFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 1505, Level = LogLevel.Warning, Message = "Npcap ist nicht auf Administratoren beschränkt: Jedes Programm auf diesem Rechner kann mitschneiden. OpenSentinel ändert diese Einstellung nicht.")]
    public static partial void NotRestricted(ILogger logger);
}
