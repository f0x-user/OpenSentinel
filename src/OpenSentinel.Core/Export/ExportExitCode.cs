namespace OpenSentinel.Core.Export;

/// <summary>Exitcodes des Befehls <c>export</c>; die Oberfläche liest daran das Ergebnis ab.</summary>
public static class ExportExitCode
{
    public const int Success = 0;
    public const int Failed = 1;
    public const int NoData = 2;

    /// <summary>Datenordner oder Ziel ohne Zugriff, meist fehlen die Adminrechte.</summary>
    public const int AccessDenied = 3;

    public const int InvalidTarget = 4;
    public const int TargetExists = 5;
    public const int DiskFull = 6;
    public const int Cancelled = 7;
}
