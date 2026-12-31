using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace OpenSentinel.SecurityTests;

/// <summary>
/// OpenSentinel darf selbst keine Daten versenden. Dieser Test verhindert, dass eigener Code
/// Netzwerkbibliotheken einbindet. Er prüft keine Fremdpakete und ersetzt keine Messung zur Laufzeit (Phase 8).
/// </summary>
public class NetworkFreedomTests
{
    [Fact]
    public void Own_assemblies_do_not_reference_network_libraries()
    {
        var files = Directory.GetFiles(AppContext.BaseDirectory, "OpenSentinel.*.dll")
            .Where(file => !Path.GetFileName(file).Contains("Tests", StringComparison.Ordinal))
            .ToArray();

        // Sichert ab, dass wirklich alle Projekte aus src/ geprüft werden.
        Assert.Equal(11, files.Length);
        Assert.Empty(files.SelectMany(file => GetNetworkReferences(file).Select(name => $"{Path.GetFileName(file)} -> {name}")));
    }

    [Fact]
    public void Check_detects_a_network_reference() =>
        Assert.Contains("System.Net.Primitives", GetNetworkReferences(typeof(HttpClient).Assembly.Location));

    // System.Net.Primitives (z. B. IPAddress) enthält nur Datentypen, wird hier aber bewusst mitgemeldet,
    // damit eine spätere Ausnahme für die Netzwerküberwachung ausdrücklich entschieden wird.
    private static List<string> GetNetworkReferences(string file)
    {
        using var pe = new PEReader(File.OpenRead(file));
        var metadata = pe.GetMetadataReader();
        return metadata.AssemblyReferences
            .Select(handle => metadata.GetString(metadata.GetAssemblyReference(handle).Name))
            .Where(name => name.StartsWith("System.Net", StringComparison.Ordinal))
            .ToList();
    }
}
