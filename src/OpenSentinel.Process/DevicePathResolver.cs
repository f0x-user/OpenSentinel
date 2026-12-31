using System.Runtime.InteropServices;

namespace OpenSentinel.Processes;

/// <summary>Wandelt Gerätepfade (\Device\HarddiskVolume3\…) in Pfade mit Laufwerksbuchstaben um.</summary>
public sealed partial class DevicePathResolver
{
    private static readonly TimeSpan ReloadInterval = TimeSpan.FromSeconds(10);

    private readonly Func<char, string?> _query;
    private readonly TimeProvider _time;
    private List<(string Device, string Drive)> _drives = [];
    private long? _loaded;

    public DevicePathResolver()
        : this(QueryDevice, TimeProvider.System)
    {
    }

    public DevicePathResolver(Func<char, string?> query, TimeProvider time)
    {
        _query = query;
        _time = time;
    }

    /// <summary>Gibt den Originalpfad zurück, wenn kein Laufwerk passt.</summary>
    public string Resolve(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return path;
        }

        var result = Find(path);
        if (result is null && (_loaded is not { } loaded || _time.GetElapsedTime(loaded) >= ReloadInterval))
        {
            Load();
            result = Find(path);
        }

        return result ?? path;
    }

    // Die Liste ist nach Länge sortiert; der Treffer muss an einer Pfadgrenze enden.
    private string? Find(string path)
    {
        foreach (var (device, drive) in _drives)
        {
            if (path.Length > device.Length && path[device.Length] == '\\' && path.StartsWith(device, StringComparison.OrdinalIgnoreCase))
            {
                return string.Concat(drive, path.AsSpan(device.Length));
            }
        }

        return null;
    }

    private void Load()
    {
        var drives = new List<(string Device, string Drive)>();
        for (var letter = 'A'; letter <= 'Z'; letter++)
        {
            if (_query(letter) is { Length: > 0 } device)
            {
                drives.Add((device.TrimEnd('\\'), $"{letter}:"));
            }
        }

        _drives = [.. drives.OrderByDescending(entry => entry.Device.Length)];
        _loaded = _time.GetTimestamp();
    }

    private static string? QueryDevice(char letter)
    {
        var buffer = new char[1024];
        var length = QueryDosDevice($"{letter}:", buffer, (uint)buffer.Length);
        if (length == 0)
        {
            return null;
        }

        var end = Array.IndexOf(buffer, '\0');
        return end > 0 ? new string(buffer, 0, end) : null;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDevice(string deviceName, [Out] char[] targetPath, uint maxCharacters);
}
