using System.Security;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Processes;

/// <summary>
/// Ermittelt SHA-256 und Signaturstand in einem einzelnen Hintergrund-Worker. Geöffnet werden ausschließlich
/// lokale Dateien, weil schon das Öffnen eines Netzwerkpfads eine Verbindung auslösen würde.
/// </summary>
public sealed class FileInspector : IAsyncDisposable
{
    private const int CacheSize = 4096;

    // Dateien, deren Inhalt erst beim Zugriff aus einem Cloudspeicher geladen würde.
    private const FileAttributes RemoteContent = FileAttributes.Offline | (FileAttributes)0x40000 | (FileAttributes)0x400000;

    private readonly ISignatureVerifier? _verifier;
    private readonly Func<string, SafeFileHandle> _open;
    private readonly Func<string, DriveType> _driveType;
    private readonly Channel<(ProcessKey Key, string Path)> _requests = Channel.CreateBounded<(ProcessKey, string)>(10_000);
    private readonly Channel<(ProcessKey Key, FileInspection Result)> _results = Channel.CreateUnbounded<(ProcessKey, FileInspection)>();
    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<CacheKey, LinkedListNode<(CacheKey Key, FileInspection Value)>> _cache = [];
    private readonly LinkedList<(CacheKey Key, FileInspection Value)> _recent = new();
    private readonly Lock _cacheLock = new();
    private readonly Task _worker;

    public FileInspector(
        ISignatureVerifier? verifier = null,
        Func<string, SafeFileHandle>? open = null,
        Func<string, DriveType>? driveType = null)
    {
        _verifier = verifier;
        _open = open ?? (path => File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        _driveType = driveType ?? (root => new DriveInfo(root).DriveType);
        _worker = Task.Run(RunAsync);
    }

    public ChannelReader<(ProcessKey Key, FileInspection Result)> Results => _results.Reader;

    /// <summary>Stellt eine Prüfung an. <see langword="false"/>, wenn die Warteschlange voll ist.</summary>
    public bool TryEnqueue(ProcessKey key, string path) => _requests.Writer.TryWrite((key, path));

    public FileInspection Inspect(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        try
        {
            // Nur „X:\…“: Gerätepfade (auch \Device\Mup) und UNC-Pfade bleiben ungeöffnet.
            if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
            {
                return NotChecked("Kein Pfad auf einem lokalen Laufwerk.");
            }

            if (_driveType(path[..3]) is not (DriveType.Fixed or DriveType.Removable))
            {
                return NotChecked("Netzlaufwerk oder nicht unterstützter Laufwerkstyp.");
            }

            if (FindObstacle(path) is { } obstacle)
            {
                return NotChecked(obstacle);
            }

            using var handle = _open(path);
            // Immer neu berechnen: Größe und Zeiten kann der Besitzer der Datei fälschen.
            var hash = Hash(handle);
            var key = new CacheKey(path.ToUpperInvariant(), hash);
            if (FromCache(key) is { } cached)
            {
                return cached;
            }

            var signature = _verifier?.Verify(path, handle)
                ?? new SignatureResult(SignatureStatus.NotChecked, null, "Keine Signaturprüfung verfügbar.");
            // Sonst ließe sich der Hash der einen Fassung mit der Signatur einer anderen verbinden.
            if (Hash(handle) != hash)
            {
                return Error("Datei wurde während der Prüfung verändert.");
            }

            var result = new FileInspection(hash, signature.Status, signature.Signer, signature.Note);
            ToCache(key, result);
            return result;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return Error("Datei nicht mehr vorhanden.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException)
        {
            return Error($"Datei nicht lesbar: {exception.Message}");
        }
    }

    public async ValueTask DisposeAsync()
    {
        _requests.Writer.TryComplete();
        await _stop.CancelAsync().ConfigureAwait(false);
        await _worker.ConfigureAwait(false);
        _stop.Dispose();
    }

    private async Task RunAsync()
    {
        try
        {
            await foreach (var (key, path) in _requests.Reader.ReadAllAsync(_stop.Token).ConfigureAwait(false))
            {
                FileInspection result;
                try
                {
                    result = Inspect(path);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                // Der Fehler wird im Datensatz sichtbar; der Worker muss für die übrigen Dateien weiterlaufen.
                catch (Exception exception)
                {
                    result = Error($"Prüfung fehlgeschlagen: {exception.Message}");
                }

                _results.Writer.TryWrite((key, result));
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private string Hash(SafeFileHandle handle)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long offset = 0;
        int read;
        while ((read = RandomAccess.Read(handle, buffer, offset)) > 0)
        {
            _stop.Token.ThrowIfCancellationRequested();
            hash.AppendData(buffer, 0, read);
            offset += read;
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    // Von der Wurzel abwärts prüfen, damit keine Verknüpfung durchlaufen wird, die ins Netzwerk zeigen könnte.
    private static string? FindObstacle(string path)
    {
        var current = path[..3];
        foreach (var part in path[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            var attributes = File.GetAttributes(current);
            if ((attributes & RemoteContent) != 0)
            {
                return "Dateiinhalt liegt nicht lokal vor.";
            }

            if ((attributes & FileAttributes.ReparsePoint) != 0 && new FileInfo(current).LinkTarget is not null)
            {
                return "Pfad enthält eine Verknüpfung.";
            }
        }

        return null;
    }

    private FileInspection? FromCache(CacheKey key)
    {
        lock (_cacheLock)
        {
            if (!_cache.TryGetValue(key, out var node))
            {
                return null;
            }

            _recent.Remove(node);
            _recent.AddFirst(node);
            return node.Value.Value;
        }
    }

    private void ToCache(CacheKey key, FileInspection value)
    {
        lock (_cacheLock)
        {
            if (_cache.ContainsKey(key))
            {
                return;
            }

            _cache[key] = _recent.AddFirst((key, value));
            if (_cache.Count > CacheSize)
            {
                _cache.Remove(_recent.Last!.Value.Key);
                _recent.RemoveLast();
            }
        }
    }

    private static FileInspection NotChecked(string note) => new(null, SignatureStatus.NotChecked, null, note);

    private static FileInspection Error(string note) => new(null, SignatureStatus.Error, null, note);

    private readonly record struct CacheKey(string Path, string Sha256);
}
