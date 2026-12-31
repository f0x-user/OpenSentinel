using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.FileSystem;
using OpenSentinel.RegistryMonitoring;

namespace OpenSentinel.Service;

/// <summary>
/// Fasst Zugriffe je Prozess, Pfad, Zuordnung und Minute zusammen. Was nicht einzeln gespeichert wird,
/// landet in einer Sammelzeile je Prozess und Minute; verworfen wird nichts. Von den Ständen einer Verbindung
/// bleibt der letzte; DNS-Anfragen werden je Prozess, Name, Typ, Status und Minute gezählt. Nicht threadsicher.
/// </summary>
internal sealed class ActivityAggregator(int ownProcessId, IReadOnlyCollection<string> systemDirectories)
{
    private readonly Dictionary<ActivityKey, (FileCategory Category, FileCounters Counters)> _files = new(KeyComparer.Instance);
    private readonly Dictionary<ActivityKey, (RegistryCategory Category, RegistryCounters Counters)> _registry = new(KeyComparer.Instance);

    private readonly Dictionary<(int, DateTime?, DateTime, NetworkProtocol, string, int, string, int), NetworkConnection> _connections = [];
    private readonly Dictionary<(int, DateTime?, DateTime, string, uint, uint), DnsQuery> _dns = [];

    public int Count => _files.Count + _registry.Count + _connections.Count + _dns.Count;

    /// <summary>
    /// Verzeichnisse, in denen reines Öffnen und Lesen nicht einzeln gespeichert wird. Ausgenommen sind
    /// Zugangsdaten: Sie stehen immer einzeln in der Ablage.
    /// </summary>
    public static IReadOnlyCollection<string> SystemDirectories() =>
    [
        .. new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft"),
        }.Where(directory => directory.Length > 0),
    ];

    /// <param name="record">Mit bereits aufgelösten Pfaden.</param>
    public void Add(FileAccessRecord record, DateTime? processCreatedUtc, AttributionQuality attribution, FileCategory category)
    {
        var counters = record.Counters;
        var changed = counters.Writes > 0 || counters.Creates > 0 || counters.Overwrites > 0 || counters.Deletes > 0
            || counters.Renames > 0 || counters.AttributeChanges > 0 || counters.Denied > 0 || counters.Failed > 0;
        var accessed = counters.Opens > 0 || counters.Reads > 0;
        // Eigene Zugriffe nie einzeln: Sonst erzeugt jedes Speichern neue Zeilen.
        var individual = record.ProcessId != ownProcessId && (changed || (accessed && (category == FileCategory.Credential || !IsInSystemDirectory(record.Path))));

        var key = new ActivityKey(
            record.ProcessId,
            processCreatedUtc,
            Minute(record.FirstUtc),
            individual ? record.Path : "",
            individual ? record.NewPath : "",
            "",
            attribution,
            !individual);
        var value = _files.GetValueOrDefault(key);
        var kept = individual ? Max(value.Category, category) : FileCategory.Other;
        _files[key] = (kept, value.Counters + counters);
    }

    public void Add(RegistryAccessRecord record, DateTime? processCreatedUtc, AttributionQuality attribution, RegistryCategory category)
    {
        var counters = record.Counters;
        var changed = counters.Creates > 0 || counters.Deletes > 0 || counters.SetValues > 0 || counters.DeleteValues > 0
            || counters.Denied > 0 || counters.Failed > 0;
        var accessed = counters.Opens > 0 || counters.ReadValues > 0;
        var individual = record.ProcessId != ownProcessId && (changed || (accessed && category != RegistryCategory.Other));

        var key = new ActivityKey(
            record.ProcessId,
            processCreatedUtc,
            Minute(record.TimeUtc),
            individual ? record.Path : "",
            "",
            individual ? record.ValueName : "",
            attribution,
            !individual);
        var value = _registry.GetValueOrDefault(key);
        var kept = individual && category > value.Category ? category : value.Category;
        _registry[key] = (kept, value.Counters + counters);
    }

    /// <param name="connection">Mit bereits zugeordnetem Prozess.</param>
    public void Add(NetworkConnection connection) =>
        _connections[(
            connection.ProcessId, connection.ProcessCreatedUtc, connection.FirstUtc, connection.Protocol,
            connection.LocalAddress, connection.LocalPort, connection.RemoteAddress, connection.RemotePort)] = connection;

    /// <param name="query">Mit zugeordnetem Prozess; die Zeit wird auf die Minute gekürzt.</param>
    public void Add(DnsQuery query)
    {
        var minute = Minute(query.MinuteUtc);
        var key = (query.ProcessId, query.ProcessCreatedUtc, minute, query.Name, query.Type, query.Status);
        var count = _dns.TryGetValue(key, out var known) ? known.Count : 0;
        _dns[key] = query with { MinuteUtc = minute, Count = count + query.Count };
    }

    public (IReadOnlyList<NetworkConnection> Connections, IReadOnlyList<DnsQuery> Dns) TakeNetwork()
    {
        var connections = _connections.Values.ToArray();
        var dns = _dns.Values.ToArray();
        _connections.Clear();
        _dns.Clear();
        return (connections, dns);
    }

    public (IReadOnlyList<FileActivity> Files, IReadOnlyList<RegistryActivity> Registry) Take()
    {
        var files = _files.Select(entry => new FileActivity(entry.Key, entry.Value.Category, entry.Value.Counters)).ToArray();
        var registry = _registry.Select(entry => new RegistryActivity(entry.Key, entry.Value.Category, entry.Value.Counters)).ToArray();
        _files.Clear();
        _registry.Clear();
        return (files, registry);
    }

    private static FileCategory Max(FileCategory left, FileCategory right) => left > right ? left : right;

    private static DateTime Minute(DateTime time) => new(time.Ticks - (time.Ticks % TimeSpan.TicksPerMinute), DateTimeKind.Utc);

    private bool IsInSystemDirectory(string path) => systemDirectories.Any(directory =>
        path.Length > directory.Length && path[directory.Length] == '\\' && path.StartsWith(directory, StringComparison.OrdinalIgnoreCase));

    // Pfade und Wertnamen unterscheidet Windows nicht nach Groß- und Kleinschreibung.
    private sealed class KeyComparer : IEqualityComparer<ActivityKey>
    {
        public static readonly KeyComparer Instance = new();

        private static readonly StringComparer Text = StringComparer.OrdinalIgnoreCase;

        public bool Equals(ActivityKey? x, ActivityKey? y) =>
            ReferenceEquals(x, y)
            || (x is not null && y is not null
                && x.ProcessId == y.ProcessId && x.ProcessCreatedUtc == y.ProcessCreatedUtc && x.MinuteUtc == y.MinuteUtc
                && x.Attribution == y.Attribution && x.IsSummary == y.IsSummary
                && Text.Equals(x.Path, y.Path) && Text.Equals(x.NewPath, y.NewPath) && Text.Equals(x.ValueName, y.ValueName));

        public int GetHashCode(ActivityKey obj) => HashCode.Combine(
            obj.ProcessId, obj.MinuteUtc, obj.Attribution, obj.IsSummary,
            Text.GetHashCode(obj.Path), Text.GetHashCode(obj.NewPath), Text.GetHashCode(obj.ValueName));
    }
}
