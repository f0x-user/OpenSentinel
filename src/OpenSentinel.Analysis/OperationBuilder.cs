using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>
/// Zusammengehörige Prozesse; die Warnung gehört zum Wurzelprozess. <see cref="Roots"/> sind die Wurzeln aller
/// über Archive verbundenen Bäume.
/// </summary>
internal sealed record Operation(ProcessKey Root, IReadOnlyCollection<ProcessKey> Roots, IReadOnlyList<ProcessBehavior> Members);

/// <summary>Wer ein Archiv geschrieben und gelesen hat.</summary>
internal sealed class ArchiveUsers
{
    public HashSet<ProcessKey> Writers { get; } = [];

    public HashSet<ProcessKey> Readers { get; } = [];
}

/// <summary>
/// Bestimmt Vorgänge aus Prozessbaum und Archivübergaben, jedes Mal neu, weil sich Einordnungen nachträglich
/// ändern können.
/// </summary>
internal sealed class OperationBuilder(
    IReadOnlyDictionary<ProcessKey, ProcessBehavior> processes,
    IReadOnlyDictionary<ProcessKey, HashSet<ProcessKey>> children,
    BoundedMap<string, ArchiveUsers> archives)
{
    public static readonly TimeSpan ArchiveLink = TimeSpan.FromMinutes(10);
    public const int MaxDepth = 32;
    public const int MaxMembers = 5000;

    /// <summary>Ob Kinder dieses Prozesses zu seinem Vorgang gehören.</summary>
    internal static bool Connects(ProcessBehavior parent) => parent.Role is not (ProgramRole.Protected or ProgramRole.Trusted);

    public Operation Build(ProcessBehavior process)
    {
        var start = Root(process);
        var roots = new HashSet<ProcessKey> { start.Key };
        var members = new Dictionary<ProcessKey, ProcessBehavior>();
        var pending = new Queue<ProcessBehavior>();
        AddTree(start, members, pending);

        (DateTime CreatedUtc, ProcessKey Root)? link = null;
        while (pending.TryDequeue(out var member))
        {
            foreach (var (path, archive) in member.WrittenArchives)
            {
                foreach (var reader in Users(path, users => users.Readers))
                {
                    if (reader.Key != member.Key && reader.ReadArchives.TryGetValue(path, out var read) && Links(reader, archive, read))
                    {
                        Join(member, reader, archive.FirstUtc);
                    }
                }
            }

            foreach (var (path, read) in member.ReadArchives)
            {
                foreach (var writer in Users(path, users => users.Writers))
                {
                    if (writer.Key != member.Key && writer.WrittenArchives.TryGetValue(path, out var archive) && Links(member, archive, read))
                    {
                        Join(writer, member, archive.FirstUtc);
                    }
                }
            }
        }

        return new Operation(link?.Root ?? start.Key, roots, [.. members.Values.OrderBy(m => m.Key.CreatedUtc).ThenBy(m => m.Key.ProcessId)]);

        void Join(ProcessBehavior writer, ProcessBehavior reader, DateTime createdUtc)
        {
            var writerRoot = Root(writer);
            var readerRoot = Root(reader);
            foreach (var root in new[] { writerRoot, readerRoot })
            {
                if (!roots.Contains(root.Key))
                {
                    AddTree(root, members, pending);
                    // Ist der Vorgang voll, bleibt der Baum ein eigener Vorgang und wird für sich bewertet.
                    if (members.ContainsKey(root.Key))
                    {
                        roots.Add(root.Key);
                    }
                }
            }

            if (writerRoot.Key != readerRoot.Key && roots.Contains(writerRoot.Key)
                && (link is null || createdUtc < link.Value.CreatedUtc))
            {
                link = (createdUtc, writerRoot.Key);
            }
        }
    }

    public ProcessBehavior Root(ProcessBehavior process)
    {
        var visited = new HashSet<ProcessKey> { process.Key };
        while (visited.Count <= MaxDepth
            && process.Info?.ParentKey is { } key
            && processes.TryGetValue(key, out var parent)
            && Connects(parent)
            && visited.Add(key))
        {
            process = parent;
        }

        return process;
    }

    private static bool Links(ProcessBehavior reader, ArchiveFact archive, ReadFact read) =>
        reader.Role is ProgramRole.Tool or ProgramRole.Unfamiliar or ProgramRole.Unknown
        && read.FirstUtc >= archive.FirstUtc
        && read.FirstUtc - archive.FirstUtc <= ArchiveLink;

    private IEnumerable<ProcessBehavior> Users(string path, Func<ArchiveUsers, HashSet<ProcessKey>> select)
    {
        if (!archives.TryGetValue(path.ToUpperInvariant(), out var users))
        {
            yield break;
        }

        foreach (var key in select(users))
        {
            if (processes.TryGetValue(key, out var process))
            {
                yield return process;
            }
        }
    }

    private void AddTree(ProcessBehavior root, Dictionary<ProcessKey, ProcessBehavior> members, Queue<ProcessBehavior> pending)
    {
        var tree = new Queue<ProcessBehavior>();
        tree.Enqueue(root);
        while (tree.TryDequeue(out var process))
        {
            if (members.Count >= MaxMembers || !members.TryAdd(process.Key, process))
            {
                continue;
            }

            pending.Enqueue(process);
            if (!Connects(process) || !children.TryGetValue(process.Key, out var keys))
            {
                continue;
            }

            foreach (var key in keys)
            {
                if (processes.TryGetValue(key, out var child))
                {
                    tree.Enqueue(child);
                }
            }
        }
    }
}
