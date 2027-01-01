using System.Diagnostics;
using System.Security;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Processes;

/// <summary>
/// Ermittelt SHA-256 und Signaturstand im Hintergrund. Große Dateien haben eine eigene Warteschlange,
/// damit sie die übrigen nicht aufhalten. Geöffnet werden ausschließlich
/// lokale Dateien, weil schon das Öffnen eines Netzwerkpfads eine Verbindung auslösen würde.
/// </summary>
public sealed class FileInspector : IAsyncDisposable
{
    private const int CacheSize = 4096;

    // Größere Dateien kann Windows nicht als Programm laden. Beide Grenzen verhindern, dass eine
    // einzelne Datei die Prüfung aller anderen aufhält.
    private const long LargeFileSize = 64L * 1024 * 1024;
    private const long MaxFileSize = 4L * 1024 * 1024 * 1024;
    private static readonly TimeSpan MaxDuration = TimeSpan.FromSeconds(30);
    // Zuschlag für große Dateien, sonst ließe sich die Prüfung durch Aufblähen der Datei umgehen.
    private const long MinBytesPerSecond = 50L * 1024 * 1024;

    // Inhalt würde erst beim Zugriff aus einem Cloudspeicher geladen (RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS).
    // „Offline“ zählt bewusst nicht: Das kann jeder Benutzer setzen und so die Prüfung umgehen.
    private const FileAttributes RemoteContent = (FileAttributes)0x40000 | (FileAttributes)0x400000;

    private readonly ISignatureVerifier? _verifier;
    private readonly Func<string, SafeFileHandle> _open;
    private readonly Func<string, DriveType> _driveType;
    private readonly TimeSpan _maxDuration;
    private readonly Func<ProcessKey, string, bool> _imageMatches;
    private readonly Channel<(ProcessKey Key, string Path)> _requests = Channel.CreateBounded<(ProcessKey, string)>(10_000);
    private readonly Channel<(ProcessKey Key, string Path)> _largeRequests = Channel.CreateBounded<(ProcessKey, string)>(1_000);
    private readonly Channel<(ProcessKey Key, FileInspection Result)> _results = Channel.CreateUnbounded<(ProcessKey, FileInspection)>();
    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<CacheKey, LinkedListNode<(CacheKey Key, FileInspection Value)>> _cache = [];
    private readonly LinkedList<(CacheKey Key, FileInspection Value)> _recent = new();
    private readonly Lock _cacheLock = new();
    private readonly Task _workers;

    public FileInspector(
        ISignatureVerifier? verifier = null,
        Func<string, SafeFileHandle>? open = null,
        Func<string, DriveType>? driveType = null,
        TimeSpan? maxDuration = null,
        Func<ProcessKey, string, bool>? imageMatches = null)
    {
        _imageMatches = imageMatches ?? RunningImage.Matches;
        _verifier = verifier;
        _open = open ?? LocalFile.Open;
        _driveType = driveType ?? (root => new DriveInfo(root).DriveType);
        _maxDuration = maxDuration ?? MaxDuration;
        _workers = Task.WhenAll(
            Task.Run(() => RunAsync(_requests.Reader, LargeFileSize)),
            Task.Run(() => RunAsync(_largeRequests.Reader, long.MaxValue)));
    }

    public ChannelReader<(ProcessKey Key, FileInspection Result)> Results => _results.Reader;

    /// <summary>Stellt eine Prüfung an. <see langword="false"/>, wenn die Warteschlange voll ist.</summary>
    public bool TryEnqueue(ProcessKey key, string path) => _requests.Writer.TryWrite((key, path));

    public FileInspection Inspect(string path) => Inspect(path, long.MaxValue)!;

    // null: Die Datei ist größer als deferAbove und gehört in die Warteschlange für große Dateien.
    private FileInspection? Inspect(string path, long deferAbove)
    {
        ArgumentNullException.ThrowIfNull(path);
        string? hash = null;
        try
        {
            // Nur „X:\…“: Gerätepfade (auch \Device\Mup) und UNC-Pfade bleiben ungeöffnet.
            if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
            {
                return NotChecked(LocalText.Of("note.notLocalPath"));
            }

            if (_driveType(path[..3]) is not (DriveType.Fixed or DriveType.Removable))
            {
                return NotChecked(LocalText.Of("note.driveType"));
            }

            using var handle = _open(path);
            if ((File.GetAttributes(handle) & RemoteContent) != 0)
            {
                return NotChecked(LocalText.Of("note.notLocalContent"));
            }

            var length = RandomAccess.GetLength(handle);
            if (length > MaxFileSize)
            {
                return Error(LocalText.Of("note.tooLarge"));
            }

            if (length > deferAbove)
            {
                return null;
            }

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            var duration = _maxDuration + TimeSpan.FromSeconds(length / MinBytesPerSecond);
            limit.CancelAfter(duration);
            var started = Stopwatch.GetTimestamp();
            // Immer neu berechnen: Größe und Zeiten kann der Besitzer der Datei fälschen.
            hash = Hash(handle, limit.Token);
            var key = new CacheKey(path.ToUpperInvariant(), hash);
            if (FromCache(key) is { } cached)
            {
                return cached;
            }

            var signature = _verifier?.Verify(path, handle)
                ?? new SignatureResult(SignatureStatus.NotChecked, null, LocalText.Of("note.noVerifier"));
            // Aus demselben Handle und vor der zweiten Prüfsumme: So gehört auch der Name zum Hash.
            var originalName = VersionResource.OriginalName(handle);
            // Der Timer kann sich unter Last verspäten.
            if (Stopwatch.GetElapsedTime(started) > duration)
            {
                throw new OperationCanceledException();
            }

            // Die Schreibsperre erfasst keine Änderungen über zuvor eingeblendete Dateien (Memory Mapping).
            if (Hash(handle, limit.Token) != hash)
            {
                return Error(LocalText.Of("note.changed"));
            }

            var result = new FileInspection(
                hash, signature.Status, signature.Signer, signature.Note, OriginalName: originalName);
            ToCache(key, result);
            return result;
        }
        catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
        {
            // Ein schon berechneter Hash bleibt erhalten, nur die Signatur gilt als ungeprüft.
            return Error(LocalText.Of("note.timeout")) with { Sha256 = hash };
        }
        catch (ReparsePointException)
        {
            return NotChecked(LocalText.Of("note.link"));
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return Error(LocalText.Of("note.gone"));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException)
        {
            var reason = exception switch
            {
                PathTooLongException => LocalText.Of("note.pathTooLong"),
                LocalFile.OplockException => LocalText.Of("note.locked"),
                _ => LocalText.Literal(exception.Message),
            };
            return Error(LocalText.Of("note.unreadable", reason));
        }
    }

    public async ValueTask DisposeAsync()
    {
        _requests.Writer.TryComplete();
        _largeRequests.Writer.TryComplete();
        await _stop.CancelAsync().ConfigureAwait(false);
        await _workers.ConfigureAwait(false);
        _stop.Dispose();
    }

    private async Task RunAsync(ChannelReader<(ProcessKey Key, string Path)> requests, long deferAbove)
    {
        try
        {
            await foreach (var (key, path) in requests.ReadAllAsync(_stop.Token).ConfigureAwait(false))
            {
                FileInspection? result;
                try
                {
                    var confirmed = _imageMatches(key, path);
                    result = Inspect(path, deferAbove);
                    if (result is null)
                    {
                        if (_largeRequests.Writer.TryWrite((key, path)))
                        {
                            continue;
                        }

                        result = NotChecked(LocalText.Of("note.queueFull"));
                    }

                    // Vor und nach der Prüfung: Dazwischen könnte die Datei ausgetauscht und neu gestartet worden sein.
                    result = Bind(result, confirmed && _imageMatches(key, path));
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                // Der Fehler wird im Datensatz sichtbar; der Worker muss für die übrigen Dateien weiterlaufen.
                catch (Exception exception)
                {
                    result = Error(LocalText.Of("note.failed", LocalText.Literal(exception.Message)));
                }

                _results.Writer.TryWrite((key, result));
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static FileInspection Bind(FileInspection result, bool confirmed)
    {
        var hint = LocalText.Of("note.notBound");
        return confirmed
            ? result with { ImageConfirmed = true }
            : result with { Note = result.Note is null ? hint : LocalText.Sentences([.. result.Note.Parts(), hint]) };
    }

    private static string Hash(SafeFileHandle handle, CancellationToken token)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long offset = 0;
        int read;
        while ((read = RandomAccess.Read(handle, buffer, offset)) > 0)
        {
            token.ThrowIfCancellationRequested();
            hash.AppendData(buffer, 0, read);
            offset += read;
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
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

    private static FileInspection NotChecked(LocalText note) => new(null, SignatureStatus.NotChecked, null, note);

    private static FileInspection Error(LocalText note) => new(null, SignatureStatus.Error, null, note);

    private readonly record struct CacheKey(string Path, string Sha256);
}
