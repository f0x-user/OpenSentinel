namespace OpenSentinel.Core.Configuration;

/// <summary>Zugang der Oberfläche zum Dienst.</summary>
public sealed class InterfaceOptions
{
    public const string SectionName = "OpenSentinel:Interface";

    /// <summary>SID des einzigen Benutzers, der die Oberfläche verwenden darf. Leer: Es gibt keine Pipe.</summary>
    public string AllowedUserSid { get; set; } = "";
}
