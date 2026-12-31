using System.Text.Json.Serialization;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Core.Messages;

/// <summary>Anfrage der Oberfläche. Nur die hier genannten Arten sind erlaubt.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(StatusRequest), "status")]
[JsonDerivedType(typeof(ProcessesRequest), "processes")]
[JsonDerivedType(typeof(ProcessDetailsRequest), "process")]
[JsonDerivedType(typeof(TimelineRequest), "timeline")]
[JsonDerivedType(typeof(AlertsRequest), "alerts")]
[JsonDerivedType(typeof(AlertDetailsRequest), "alert")]
[JsonDerivedType(typeof(AcknowledgeRequest), "acknowledge")]
public abstract record PipeRequest
{
    /// <summary>Ob alle Werte in den erlaubten Grenzen liegen. Der Dienst verwirft alles andere.</summary>
    [JsonIgnore]
    public virtual bool IsValid => true;

    protected static bool IsPlausible(DateTime time) => time.Kind == DateTimeKind.Utc && time.Year is >= 2000 and < 2200;

    // PID 0 und 4 haben keine sinnvolle Erstellungszeit, der Schlüssel muss trotzdem abfragbar sein.
    protected static bool IsPlausible(ProcessKey key) =>
        key.ProcessId >= 0 && key.CreatedUtc.Kind == DateTimeKind.Utc && key.CreatedUtc.Year is >= 1601 and < 2200;
}

public sealed record StatusRequest : PipeRequest;

/// <summary>Alle laufenden Prozesse.</summary>
public sealed record ProcessesRequest : PipeRequest;

/// <summary>Ein Prozess mit seinen letzten Verbindungen, DNS-Anfragen, Datei- und Registry-Zugriffen.</summary>
public sealed record ProcessDetailsRequest(ProcessKey Process) : PipeRequest
{
    public override bool IsValid => IsPlausible(Process);
}

/// <summary>Die neuesten Ereignisse im Zeitraum.</summary>
/// <param name="Search">Teil eines Programmpfads oder Ziels; ohne Platzhalter.</param>
/// <param name="Process">Nur Ereignisse dieses Prozesses.</param>
public sealed record TimelineRequest(
    DateTime FromUtc,
    DateTime ToUtc,
    IReadOnlyList<TimelineKind> Kinds,
    string? Search,
    ProcessKey? Process,
    int Limit) : PipeRequest
{
    public const int MaxLimit = 1000;
    public const int MaxSearchLength = 200;

    public override bool IsValid =>
        IsPlausible(FromUtc) && IsPlausible(ToUtc) && FromUtc <= ToUtc
        && Kinds.Count is > 0 and <= 20 && Kinds.All(Enum.IsDefined)
        && (Search is null || Search.Length <= MaxSearchLength)
        && (Process is not { } key || IsPlausible(key))
        && Limit is > 0 and <= MaxLimit;
}

/// <summary>Alle offenen und die neuesten übrigen Warnungen, ohne Zeitleiste.</summary>
public sealed record AlertsRequest : PipeRequest;

public sealed record AlertDetailsRequest(Guid Id) : PipeRequest;

/// <summary>Bestätigt eine Warnung als gesehen.</summary>
/// <param name="Level">Die Stufe, die der Benutzer gesehen hat. Ist sie inzwischen höher, wird abgelehnt.</param>
public sealed record AcknowledgeRequest(Guid Id, RiskLevel Level) : PipeRequest
{
    public override bool IsValid => Enum.IsDefined(Level);
}
