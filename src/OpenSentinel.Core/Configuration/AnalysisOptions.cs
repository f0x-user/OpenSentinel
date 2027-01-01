namespace OpenSentinel.Core.Configuration;

/// <summary>Verhaltensanalyse, die aus den Beobachtungen Warnungen macht.</summary>
public sealed class AnalysisOptions
{
    public const string SectionName = "OpenSentinel:Analysis";

    public bool Enabled { get; set; } = true;

    /// <summary>SHA-256 von Programmdateien, denen der Benutzer vertraut.</summary>
    public string[] AllowedSha256 { get; set; } = [];

    /// <summary>
    /// Ausgelesene Computerdaten auch dann als Warnung ab Niedrig melden, wenn nur signierte Programme beteiligt
    /// sind.
    /// </summary>
    public bool ReportSignedSystemProfiling { get; set; }
}
