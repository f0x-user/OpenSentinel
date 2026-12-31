using System.Runtime.InteropServices;

namespace OpenSentinel.Network.Capture;

/// <summary>
/// Lädt wpcap.dll ausschließlich aus dem Npcap-Ordner unter System32. Ohne dieses Vorladen würde Windows
/// die DLL auch über PATH suchen, und der Dienst läuft mit hohen Rechten.
/// </summary>
public static class NpcapLibrary
{
    public static string DefaultDirectory => Path.Combine(Environment.SystemDirectory, "Npcap");

    /// <returns><see langword="false"/>, wenn Npcap nicht installiert ist oder nicht geladen werden kann.</returns>
    public static bool TryLoad(string directory)
    {
        var path = Path.Combine(directory, "wpcap.dll");
        return Path.IsPathFullyQualified(path) && File.Exists(path) && NativeLibrary.TryLoad(path, out _);
    }
}
