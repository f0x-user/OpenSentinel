using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using OpenSentinel.ETW;
using OpenSentinel.Network;

namespace OpenSentinel.SecurityTests;

/// <summary>
/// OpenSentinel darf selbst keine Daten versenden. Dieser Test verhindert, dass eigener Code
/// Netzwerkbibliotheken einbindet. Er prüft keine Fremdpakete und ersetzt keine Messung zur Laufzeit (Phase 8).
/// </summary>
public class NetworkFreedomTests
{
    // Ausnahme für die Netzwerküberwachung: Diese beiden Projekte dürfen allein den Datentyp IPAddress
    // verwenden. Er kann weder eine Verbindung aufbauen noch Namen auflösen.
    private const string AddressLibrary = "System.Net.Primitives";
    private static readonly string[] AddressUsers = ["OpenSentinel.ETW.dll", "OpenSentinel.Network.dll"];

    [Fact]
    public void Own_assemblies_do_not_reference_network_libraries()
    {
        var files = Directory.GetFiles(AppContext.BaseDirectory, "OpenSentinel.*.dll")
            .Where(file => !Path.GetFileName(file).Contains("Tests", StringComparison.Ordinal))
            .ToArray();

        // Sichert ab, dass wirklich alle Projekte aus src/ geprüft werden.
        Assert.Equal(11, files.Length);
        Assert.Empty(files.SelectMany(file => GetNetworkReferences(file)
            .Where(name => name != AddressLibrary || !AddressUsers.Contains(Path.GetFileName(file)))
            .Select(name => $"{Path.GetFileName(file)} -> {name}")));
    }

    [Theory]
    [InlineData(typeof(NetworkTraceSession))]
    [InlineData(typeof(ConnectionCorrelator))]
    public void Network_monitoring_uses_only_the_address_type(Type type) =>
        Assert.Equal(["System.Net.IPAddress"], GetTypesFrom(type.Assembly.Location, AddressLibrary));

    [Fact]
    public void Check_detects_a_network_reference() =>
        Assert.Contains("System.Net.Primitives", GetNetworkReferences(typeof(HttpClient).Assembly.Location));

    private static List<string> GetNetworkReferences(string file)
    {
        using var pe = new PEReader(File.OpenRead(file));
        var metadata = pe.GetMetadataReader();
        return metadata.AssemblyReferences
            .Select(handle => metadata.GetString(metadata.GetAssemblyReference(handle).Name))
            .Where(name => name.StartsWith("System.Net", StringComparison.Ordinal))
            .ToList();
    }

    private static List<string> GetTypesFrom(string file, string assembly)
    {
        using var pe = new PEReader(File.OpenRead(file));
        var metadata = pe.GetMetadataReader();
        return metadata.TypeReferences
            .Select(metadata.GetTypeReference)
            .Where(type => type.ResolutionScope.Kind == HandleKind.AssemblyReference
                && metadata.GetString(metadata.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope).Name) == assembly)
            .Select(type => $"{metadata.GetString(type.Namespace)}.{metadata.GetString(type.Name)}")
            .ToList();
    }
}
