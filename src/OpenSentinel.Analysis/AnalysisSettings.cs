namespace OpenSentinel.Analysis;

/// <param name="ProgramDirectories">Die Program-Files-Ordner und der Ordner von Windows Defender unter ProgramData.</param>
/// <param name="IsSystemLibrary">Ob es eine Datei dieses Namens in System32 gibt.</param>
/// <param name="IsExternal">Ohne Angabe <see cref="NetworkScope.IsExternal"/>.</param>
/// <param name="ReportSignedSystemProfiling">Ausgelesene Computerdaten auch bei signierten Programmen melden.</param>
public sealed record AnalysisSettings(
    int OwnProcessId,
    string WindowsDirectory,
    IReadOnlyCollection<string> ProgramDirectories,
    IReadOnlySet<string> AllowedSha256,
    Func<string, bool> IsSystemLibrary,
    Func<string, bool>? IsExternal = null,
    bool ReportSignedSystemProfiling = false);
