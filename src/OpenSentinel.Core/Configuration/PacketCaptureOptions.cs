namespace OpenSentinel.Core.Configuration;

/// <summary>Optionaler Paketmitschnitt mit Npcap. Ohne <see cref="Enabled"/> bleibt er vollständig aus.</summary>
public sealed class PacketCaptureOptions
{
    public const string SectionName = "OpenSentinel:PacketCapture";

    public bool Enabled { get; set; }
}
