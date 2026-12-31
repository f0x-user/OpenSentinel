namespace OpenSentinel.UnitTests;

/// <summary>Eigener Temp-Ordner, der nach dem Test entfernt wird.</summary>
internal sealed class TempDirectory : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("OpenSentinel-").FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => Directory.Delete(Path, recursive: true);
}
