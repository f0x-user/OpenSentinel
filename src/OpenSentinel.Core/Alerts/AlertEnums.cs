namespace OpenSentinel.Core.Alerts;

public enum RiskLevel
{
    Information,
    Low,
    Medium,
    High,
    Critical,
}

/// <summary>Technisch beobachtet, daraus abgeleitet oder nicht verifiziert.</summary>
public enum StatementKind
{
    Observation,
    Inference,
    Hypothesis,
}

public enum Confidence
{
    Low,
    Medium,
    High,
}

/// <summary>Merkmale einer Warnung. Die Werte werden gespeichert und dürfen sich nicht ändern.</summary>
public enum IndicatorKind
{
    UnfamiliarProgram = 1,
    NewProgram = 2,
    ChangedProgram = 3,
    ManyPersonalFiles = 10,
    CredentialAccess = 11,
    ArchiveAfterRead = 12,
    ArchiveHandover = 13,
    SystemProfiling = 14,
    SystemDataStored = 15,
    UploadAfterRead = 20,
    LargeUpload = 21,
    NewDestination = 22,
    NoDomain = 23,
    ManyDestinations = 24,
    ExternalContactAfterInterpreter = 25,
    InterpreterFromDocumentApp = 30,
    InterpreterFromUnfamiliar = 31,
    HiddenCommand = 32,
    SystemNameElsewhere = 33,
    UnusualModule = 34,
    AutostartChange = 40,
    SecurityChange = 50,
}
