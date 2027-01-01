using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

public sealed partial class BehaviorAnalyzer
{
    /// <summary>Neuer oder geänderter Stand eines Prozesses.</summary>
    public void Observe(ProcessInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (info.Key.ProcessId == _settings.OwnProcessId)
        {
            return;
        }

        var process = GetOrAdd(info.Key);
        if (info.Equals(process.Info))
        {
            return;
        }

        if (process.Info?.ParentKey is { } oldParent && oldParent != info.ParentKey && _children.TryGetValue(oldParent, out var siblings))
        {
            siblings.Remove(info.Key);
        }

        process.Info = info;
        var before = process.Role;
        process.Role = ProgramClassifier.Classify(info, _settings);
        process.IsRenamedTool = process.Role == ProgramRole.Tool
            && ProgramClassifier.OriginalTool(info) is { } original && original != process.Name
            && !ProgramClassifier.IsProtectedLocation(info.ImagePath!, _settings);
        process.Seen(info.EndedUtc ?? info.Key.CreatedUtc);
        _dirty.Add(info.Key);
        // Die Elternbeziehung oder die Einordnung kann erst jetzt bekannt sein.
        if (process.NearSystemData || SystemDataRules.Kinds(process).Count > 0
            || (_children.TryGetValue(info.Key, out var below)
                && below.Any(child => _processes.TryGetValue(child, out var known) && known.NearSystemData)))
        {
            MarkSystemData(process);
        }

        if (process.Role != before)
        {
            // Die Warnung kann bei einem Vorfahren liegen, der durch die neue Einordnung nicht mehr dazugehört.
            var ancestor = process;
            for (var depth = 0; depth < OperationBuilder.MaxDepth && ancestor.Info?.ParentKey is { } up
                && _processes.TryGetValue(up, out ancestor!); depth++)
            {
                _dirty.Add(up);
            }
        }

        if (info.ParentKey is { } parent)
        {
            if (!_children.TryGetValue(parent, out var children))
            {
                _children[parent] = children = [];
            }

            children.Add(info.Key);
        }

        _programs.Observe(process);

        // Von der Einordnung hängt ab, zu welchem Vorgang die Kinder gehören.
        if (_children.TryGetValue(info.Key, out var own))
        {
            _dirty.UnionWith(own);
        }

        if (info is { ImagePath: { } path, Inspection.Sha256: { } hash })
        {
            var seen = info.Key.CreatedUtc > _startUtc ? info.Key.CreatedUtc : _startUtc;
            _baseline.Record(BaselineKind.Program, path, hash, seen);
        }
    }

    public void ObserveFile(
        ProcessKey? process, DateTime firstUtc, DateTime lastUtc, string path, string newPath, FileCategory category,
        FileCounters counters, AttributionQuality attribution)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(newPath);

        // Zehntausende Zugriffe je Sekunde: Unerhebliches zuerst und ohne Allokation verwerfen.
        var read = counters.Reads > 0;
        var written = counters.Writes > 0 || counters.Creates > 0 || counters.Overwrites > 0;
        var renamed = counters.Renames > 0;
        // Ein Update zählt, gleich welcher Prozess schreibt, auch ohne Zuordnung.
        if (written || renamed)
        {
            _programs.ObserveWrite(path, newPath, written, renamed, firstUtc);
        }

        var personal = read && ObservationRules.IsPersonalCategory(category);
        var credential = read && category == FileCategory.Credential;
        var archiveRead = read && category == FileCategory.Archive;
        var archive = (written && category == FileCategory.Archive) || (renamed && ObservationRules.IsArchive(newPath));
        var startup = (written && ObservationRules.IsStartupFile(path)) || (renamed && ObservationRules.IsStartupFile(newPath));
        var dataPath = renamed && ObservationRules.IsDataFile(newPath) ? newPath
            : written && ObservationRules.IsDataFile(path) ? path
            : null;
        if (!(personal || credential || archiveRead || archive || startup || dataPath is not null)
            || process is not { } key || key.ProcessId == _settings.OwnProcessId)
        {
            return;
        }

        // Ein schon gemerkter Pfad ist geprüft.
        if (dataPath is not null && !(_processes.TryGetValue(key, out var writer) && writer.DataFiles.ContainsKey(dataPath))
            && ProgramClassifier.IsProtectedLocation(dataPath, _settings))
        {
            dataPath = null;
            if (!(personal || credential || archiveRead || archive || startup))
            {
                return;
            }
        }

        if (personal && !ObservationRules.IsPersonalPath(path, _settings))
        {
            personal = false;
            if (!(archive || startup || dataPath is not null))
            {
                return;
            }
        }

        var behavior = GetOrAdd(key);
        behavior.Seen(lastUtc);
        if (dataPath is not null)
        {
            behavior.AddDataFile(dataPath, firstUtc, lastUtc, counters.BytesWritten, attribution);
        }

        // Geschrieben wird ständig: Allein deshalb wird nur neu bewertet, wenn schon Computerdaten gemerkt sind.
        if (personal || credential || archiveRead || archive || startup || IsNearSystemData(behavior))
        {
            _dirty.Add(key);
        }

        var fact = personal || credential || archiveRead ? new ReadFact(firstUtc, lastUtc, counters.BytesRead, attribution) : null;
        if (personal && !ProcessBehavior.AddRead(behavior.Personal, ProcessBehavior.MaxPersonal, path, fact!))
        {
            behavior.PersonalOverflow += counters.Reads;
        }

        if (credential)
        {
            ProcessBehavior.AddRead(behavior.Credentials, ProcessBehavior.MaxCredentials, path, fact!);
        }

        if (archiveRead)
        {
            ProcessBehavior.AddRead(behavior.ReadArchives, ProcessBehavior.MaxArchives, path, fact!);
            Users(path).Readers.Add(key);
        }

        if (archive)
        {
            var target = renamed && ObservationRules.IsArchive(newPath) ? newPath : path;
            behavior.AddArchive(target, new ArchiveFact(firstUtc, lastUtc, counters.BytesWritten, attribution));
            var users = Users(target);
            users.Writers.Add(key);

            // Ein Leser kann vor dem Schreiber gemeldet worden sein.
            _dirty.UnionWith(users.Readers);
        }

        if (startup)
        {
            var target = ObservationRules.IsStartupFile(newPath) ? newPath : path;
            ProcessBehavior.AddChange(behavior.Autostart, new ChangeFact(firstUtc, target, attribution));
        }
    }

    public void ObserveRegistry(
        ProcessKey? process, DateTime timeUtc, string path, string valueName, RegistryCategory category, RegistryCounters counters,
        AttributionQuality attribution)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(valueName);
        // Bloßes Öffnen ist kein Lesen.
        if (counters.ReadValues > 0 && SystemDataClassifier.Registry(path, valueName) is { } kind)
        {
            ObserveSystemData(process, timeUtc, kind, path, attribution);
        }

        var security = ObservationRules.IsSecurityChange(path, valueName, category, counters);
        var autostart = !security && ObservationRules.IsAutostartChange(path, valueName, category, counters);
        if (!(security || autostart) || process is not { } key || key.ProcessId == _settings.OwnProcessId)
        {
            return;
        }

        var behavior = GetOrAdd(key);
        behavior.Seen(timeUtc);
        _dirty.Add(key);
        var target = valueName.Length > 0 ? $@"{path}\{valueName}" : path;
        ProcessBehavior.AddChange(security ? behavior.Security : behavior.Autostart, new ChangeFact(timeUtc, target, attribution));
    }

    /// <summary>Eine WMI-Abfrage; nur die Klasse ist bekannt.</summary>
    public void Observe(WmiAccess access, ProcessKey? process, AttributionQuality attribution)
    {
        ArgumentNullException.ThrowIfNull(access);
        if (SystemDataClassifier.Class(access.ClassName) is { } kind)
        {
            ObserveSystemData(process, access.TimeUtc, kind, $"WMI: {access.ClassName}", attribution);
        }
    }

    /// <summary>Stand einer Verbindung mit absoluten Summen.</summary>
    public void Observe(NetworkConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (connection.ProcessCreatedUtc is not { } created || connection.ProcessId == _settings.OwnProcessId
            || !(_settings.IsExternal ?? NetworkScope.IsExternal)(connection.RemoteAddress))
        {
            return;
        }

        var id = new ConnectionKey(
            connection.ProcessId, created, connection.FirstUtc, connection.Protocol,
            connection.LocalAddress, connection.LocalPort, connection.RemoteAddress, connection.RemotePort);
        var known = _connections.TryGetValue(id, out var previous);
        if (known && connection.LastUtc < previous.LastUtc)
        {
            return;
        }

        var sent = Math.Max(0, connection.BytesSent - previous.Sent);
        var received = Math.Max(0, connection.BytesReceived - previous.Received);
        var from = known ? previous.LastUtc : connection.StartedUtc ?? connection.FirstUtc;
        _connections.Set(id, (connection.LastUtc, connection.BytesSent, connection.BytesReceived), out _);

        var key = new ProcessKey(connection.ProcessId, created);
        var behavior = GetOrAdd(key);
        behavior.Seen(connection.LastUtc);
        _dirty.Add(key);
        var contact = new Contact(
            connection.RemoteAddress, connection.HostName, connection.Direction == ConnectionDirection.Outbound,
            connection.FirstUtc, connection.LastUtc, connection.Attribution);
        behavior.AddContact(contact);
        if (sent > 0 || received > 0)
        {
            behavior.AddTraffic(new TrafficFact(
                from, connection.LastUtc, connection.HostName ?? connection.RemoteAddress, sent, received, connection.Attribution));
        }
    }

    public void Observe(ModuleLoad module, ProcessKey? process, AttributionQuality attribution)
    {
        ArgumentNullException.ThrowIfNull(module);
        if (process is not { } key || key.ProcessId == _settings.OwnProcessId
            || ProgramClassifier.IsProtectedLocation(module.Path, _settings))
        {
            return;
        }

        var name = module.Path[(module.Path.LastIndexOf('\\') + 1)..];
        var systemName = !ObservationRules.IsRedistributable(name) && _settings.IsSystemLibrary(name);
        var userFolder = module.Path.Length > 2 && module.Path.AsSpan(2).StartsWith(@"\Users\", StringComparison.OrdinalIgnoreCase);
        if (!(systemName || userFolder))
        {
            return;
        }

        var behavior = GetOrAdd(key);
        behavior.Seen(module.TimeUtc);
        _dirty.Add(key);
        var fact = new ChangeFact(module.TimeUtc, module.Path, attribution);
        if (systemName)
        {
            ProcessBehavior.AddChange(behavior.SystemNamedModules, fact);
        }

        if (userFolder)
        {
            ProcessBehavior.AddChange(behavior.UserModules, fact);
        }
    }

    public void Observe(MonitoringGap gap)
    {
        ArgumentNullException.ThrowIfNull(gap);
        if (_gaps.Count >= MaxGaps)
        {
            _gaps.Dequeue();
        }

        _gaps.Enqueue(gap);
        if (_newGaps.Count < MaxGaps)
        {
            _newGaps.Add(gap);
        }
    }

    private void ObserveSystemData(
        ProcessKey? process, DateTime timeUtc, SystemDataKind kind, string source, AttributionQuality attribution)
    {
        if (process is not { } key || key.ProcessId == _settings.OwnProcessId)
        {
            return;
        }

        var behavior = GetOrAdd(key);
        behavior.Seen(timeUtc);
        behavior.AddSystemData(source, new SystemDataFact(kind, timeUtc, timeUtc, attribution));
        MarkSystemData(behavior);
        _dirty.Add(key);
    }

    // Markiert bis zur Wurzel des Vorgangs, damit auch Geschwister als nahe gelten.
    private void MarkSystemData(ProcessBehavior process)
    {
        for (var depth = 0; depth <= OperationBuilder.MaxDepth; depth++)
        {
            process.NearSystemData = true;
            if (Connected(process) is not { } parent)
            {
                return;
            }

            process = parent;
        }
    }

    private bool IsNearSystemData(ProcessBehavior process)
    {
        for (var depth = 0; depth <= OperationBuilder.MaxDepth; depth++)
        {
            if (process.NearSystemData)
            {
                return true;
            }

            if (Connected(process) is not { } parent)
            {
                return false;
            }

            process = parent;
        }

        return false;
    }

    private ProcessBehavior? Connected(ProcessBehavior process) =>
        process.Info?.ParentKey is { } key && _processes.TryGetValue(key, out var parent) && OperationBuilder.Connects(parent)
            ? parent
            : null;

    private ProcessBehavior GetOrAdd(ProcessKey key)
    {
        if (_processes.TryGetValue(key, out var process))
        {
            return process;
        }

        if (_processes.Count >= MaxProcesses)
        {
            // Gesammelt verdrängen, damit nicht jeder neue Prozess alle durchsucht.
            foreach (var oldest in _processes.Values.OrderBy(p => p.LastSeenUtc).Take(MaxProcesses / 10).ToArray())
            {
                Remove(oldest);
            }
        }

        process = new ProcessBehavior(key);
        _processes.Add(key, process);
        return process;
    }

    private ArchiveUsers Users(string path)
    {
        var id = path.ToUpperInvariant();
        if (!_archives.TryGetValue(id, out var users))
        {
            users = new ArchiveUsers();
            _archives.Set(id, users, out _);
        }

        // Je Archiv genügen wenige Beteiligte.
        if (users.Readers.Count >= ProcessBehavior.MaxArchives)
        {
            users.Readers.Clear();
        }

        if (users.Writers.Count >= ProcessBehavior.MaxArchives)
        {
            users.Writers.Clear();
        }

        return users;
    }
}
