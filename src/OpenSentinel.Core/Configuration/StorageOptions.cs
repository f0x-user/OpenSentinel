namespace OpenSentinel.Core.Configuration;

/// <summary>Grenzwerte für die lokale Speicherung. Werden seit Phase 2 auf die Prozessdaten angewendet.</summary>
public sealed class StorageOptions
{
    public const string SectionName = "OpenSentinel:Storage";

    /// <summary>Datenordner; leer bedeutet %ProgramData%\OpenSentinel, sonst ein absoluter lokaler Pfad.</summary>
    public string DataDirectory { get; set; } = "";

    /// <summary>Aufbewahrung normaler Ereignisse in Tagen.</summary>
    public int RetentionDays { get; set; } = 7;

    /// <summary>Aufbewahrung von Paketmitschnitten in Stunden, höchstens 24.</summary>
    public int PacketCaptureRetentionHours { get; set; } = 24;

    /// <summary>Obergrenze für alle gespeicherten Daten in MB.</summary>
    public int MaxTotalSizeMB { get; set; } = 1024;

    /// <summary>Obergrenze für eine einzelne Logdatei in MB.</summary>
    public int MaxLogFileSizeMB { get; set; } = 50;
}
