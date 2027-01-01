using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

internal sealed record ReadFact(DateTime FirstUtc, DateTime LastUtc, long Bytes, AttributionQuality Attribution);

internal sealed record ArchiveFact(DateTime FirstUtc, DateTime LastUtc, long Bytes, AttributionQuality Attribution);

/// <summary>Externe Gegenstelle eines Prozesses.</summary>
internal sealed record Contact(
    string Address, string? HostName, bool Outbound, DateTime FirstUtc, DateTime LastUtc, AttributionQuality Attribution)
{
    public string Target => HostName ?? Address;
}

/// <summary>Zuwachs einer externen Verbindung zwischen zwei Ständen.</summary>
internal sealed record TrafficFact(
    DateTime FromUtc, DateTime ToUtc, string Target, long Sent, long Received, AttributionQuality Attribution);

/// <summary>Änderung an Autostart oder Sicherheitseinstellungen, geladenes Modul.</summary>
internal sealed record ChangeFact(DateTime TimeUtc, string Path, AttributionQuality Attribution);

/// <summary>Geschriebene Datendatei. Wird an Ort und Stelle fortgeschrieben, damit Wiederholungen nichts anlegen.</summary>
internal sealed class DataWrite(DateTime firstUtc, DateTime lastUtc, long bytes, AttributionQuality attribution)
{
    public DateTime FirstUtc { get; private set; } = firstUtc;

    public DateTime LastUtc { get; private set; } = lastUtc;

    public long Bytes { get; private set; } = bytes;

    public AttributionQuality Attribution { get; private set; } = attribution;

    public void Add(DateTime firstUtc, DateTime lastUtc, long bytes, AttributionQuality attribution)
    {
        FirstUtc = firstUtc < FirstUtc ? firstUtc : FirstUtc;
        LastUtc = lastUtc > LastUtc ? lastUtc : LastUtc;
        Bytes += bytes;
        Attribution = ProcessBehavior.Weakest(Attribution, attribution);
    }
}

/// <summary>Gelesene Computerdaten einer Fundstelle.</summary>
internal sealed record SystemDataFact(SystemDataKind Kind, DateTime FirstUtc, DateTime LastUtc, AttributionQuality Attribution);

/// <summary>Gemerktes Verhalten eines Prozesses. Alle Sammlungen sind begrenzt.</summary>
internal sealed class ProcessBehavior(ProcessKey key)
{
    public const int MaxPersonal = 500;
    public const int MaxCredentials = 50;
    public const int MaxArchives = 50;
    public const int MaxContacts = 200;
    public const int MaxTraffic = 1000;
    public const int MaxOther = 20;
    public const int MaxSystemDataPerKind = 20;
    public const int MaxDataFiles = 50;

    private static readonly StringComparer Paths = StringComparer.OrdinalIgnoreCase;

    public ProcessKey Key { get; } = key;

    public ProcessInfo? Info { get; set; }

    public ProgramRole Role { get; set; }

    /// <summary>Programmkennung, wenn das Programm je Programm bewertet wird, sonst <see langword="null"/>.</summary>
    public string? ProgramKey { get; set; }

    /// <summary>Jüngste Beobachtungszeit.</summary>
    public DateTime LastSeenUtc { get; private set; } = key.CreatedUtc;

    public Dictionary<string, ReadFact> Personal { get; } = new(Paths);

    /// <summary>Lesezugriffe auf persönliche Dateien, die nicht mehr einzeln gemerkt wurden.</summary>
    public long PersonalOverflow { get; set; }

    public Dictionary<string, ReadFact> Credentials { get; } = new(Paths);

    public Dictionary<string, ArchiveFact> WrittenArchives { get; } = new(Paths);

    public Dictionary<string, ReadFact> ReadArchives { get; } = new(Paths);

    public Dictionary<string, Contact> Contacts { get; } = [];

    public Queue<TrafficFact> Traffic { get; } = new();

    public List<ChangeFact> Autostart { get; } = [];

    public List<ChangeFact> Security { get; } = [];

    /// <summary>Module mit dem Namen einer Systemdatei.</summary>
    public List<ChangeFact> SystemNamedModules { get; } = [];

    /// <summary>Module aus Benutzerordnern.</summary>
    public List<ChangeFact> UserModules { get; } = [];

    /// <summary>Gelesene Computerdaten je Fundstelle.</summary>
    public Dictionary<string, SystemDataFact> SystemData { get; } = new(Paths);

    /// <summary>Geschriebene Datendateien außerhalb geschützter Orte.</summary>
    public Dictionary<string, DataWrite> DataFiles { get; } = new(Paths);

    /// <summary>Er oder ein Prozess unter ihm hat Computerdaten; dann zählen auch geschriebene Dateien sofort.</summary>
    public bool NearSystemData { get; set; }

    public string Program => Info?.ImagePath ?? DisplayText.UnnamedProgram(Key.ProcessId);

    public string Name => ProgramClassifier.ProgramName(Info?.ImagePath);

    /// <summary>Unter welchem Namen das Programm Befehle ausführt: bei Werkzeugen der ursprüngliche.</summary>
    public string ToolName => (Info is null ? null : ProgramClassifier.OriginalTool(Info)) ?? Name;

    /// <summary>Werkzeug außerhalb der geschützten Orte, dessen Datei nicht so heißt wie ursprünglich.</summary>
    public bool IsRenamedTool { get; set; }

    public bool IsCheckPending => Role == ProgramRole.Unknown && (Info?.Inspection is null || Info.ImagePath is null);

    public void Seen(DateTime timeUtc)
    {
        if (timeUtc > LastSeenUtc)
        {
            LastSeenUtc = timeUtc;
        }
    }

    /// <summary><see langword="false"/>, wenn die Sammlung voll ist.</summary>
    public static bool AddRead(Dictionary<string, ReadFact> reads, int capacity, string path, ReadFact read)
    {
        if (reads.TryGetValue(path, out var known))
        {
            reads[path] = new ReadFact(
                Min(known.FirstUtc, read.FirstUtc), Max(known.LastUtc, read.LastUtc), known.Bytes + read.Bytes,
                Weakest(known.Attribution, read.Attribution));
            return true;
        }

        if (reads.Count >= capacity)
        {
            return false;
        }

        reads.Add(path, read);
        return true;
    }

    public void AddArchive(string path, ArchiveFact archive)
    {
        if (WrittenArchives.TryGetValue(path, out var known))
        {
            WrittenArchives[path] = new ArchiveFact(
                Min(known.FirstUtc, archive.FirstUtc), Max(known.LastUtc, archive.LastUtc), known.Bytes + archive.Bytes,
                Weakest(known.Attribution, archive.Attribution));
        }
        else if (WrittenArchives.Count < MaxArchives)
        {
            WrittenArchives.Add(path, archive);
        }
    }

    /// <summary>Je Art begrenzt: Viele Schlüssel einer Art verdrängen so keine andere.</summary>
    public void AddSystemData(string source, SystemDataFact fact)
    {
        if (SystemData.TryGetValue(source, out var known))
        {
            SystemData[source] = new SystemDataFact(
                fact.Kind, Min(known.FirstUtc, fact.FirstUtc), Max(known.LastUtc, fact.LastUtc),
                Weakest(known.Attribution, fact.Attribution));
            return;
        }

        var count = 0;
        (string Source, DateTime LastUtc) oldest = ("", DateTime.MaxValue);
        foreach (var (key, value) in SystemData)
        {
            if (value.Kind == fact.Kind)
            {
                count++;
                oldest = value.LastUtc < oldest.LastUtc ? (key, value.LastUtc) : oldest;
            }
        }

        if (count >= MaxSystemDataPerKind)
        {
            if (fact.LastUtc <= oldest.LastUtc)
            {
                return;
            }

            SystemData.Remove(oldest.Source);
        }

        SystemData.Add(source, fact);
    }

    public void AddDataFile(string path, DateTime firstUtc, DateTime lastUtc, long bytes, AttributionQuality attribution)
    {
        if (DataFiles.TryGetValue(path, out var known))
        {
            known.Add(firstUtc, lastUtc, bytes, attribution);
            return;
        }

        if (DataFiles.Count >= MaxDataFiles)
        {
            var oldest = DataFiles.MinBy(entry => entry.Value.LastUtc);
            if (lastUtc <= oldest.Value.LastUtc)
            {
                return;
            }

            DataFiles.Remove(oldest.Key);
        }

        DataFiles.Add(path, new DataWrite(firstUtc, lastUtc, bytes, attribution));
    }

    public void AddContact(Contact contact)
    {
        if (Contacts.TryGetValue(contact.Address, out var known))
        {
            Contacts[contact.Address] = known with
            {
                HostName = known.HostName ?? contact.HostName,
                Outbound = known.Outbound || contact.Outbound,
                FirstUtc = Min(known.FirstUtc, contact.FirstUtc),
                LastUtc = Max(known.LastUtc, contact.LastUtc),
                Attribution = Weakest(known.Attribution, contact.Attribution),
            };
        }
        else if (Contacts.Count < MaxContacts)
        {
            Contacts.Add(contact.Address, contact);
        }
    }

    public void AddTraffic(TrafficFact traffic)
    {
        if (Traffic.Count >= MaxTraffic)
        {
            Traffic.Dequeue();
        }

        Traffic.Enqueue(traffic);
    }

    public static void AddChange(List<ChangeFact> changes, ChangeFact change)
    {
        var index = changes.FindIndex(known => Paths.Equals(known.Path, change.Path));
        if (index >= 0)
        {
            // Je Pfad zählt die jüngste Änderung; sie hält den Eintrag auch am längsten.
            changes[index] = change.TimeUtc > changes[index].TimeUtc ? change : changes[index];
        }
        else if (changes.Count < MaxOther)
        {
            changes.Add(change);
        }
    }

    /// <summary>Vergisst alles, was vor <paramref name="cutoffUtc"/> beobachtet wurde.</summary>
    public void Prune(DateTime cutoffUtc)
    {
        Remove(Personal, read => read.LastUtc < cutoffUtc);
        Remove(Credentials, read => read.LastUtc < cutoffUtc);
        Remove(ReadArchives, read => read.LastUtc < cutoffUtc);
        Remove(WrittenArchives, archive => archive.LastUtc < cutoffUtc);
        Remove(Contacts, contact => contact.LastUtc < cutoffUtc);
        Remove(SystemData, fact => fact.LastUtc < cutoffUtc);
        Remove(DataFiles, write => write.LastUtc < cutoffUtc);
        while (Traffic.TryPeek(out var oldest) && oldest.ToUtc < cutoffUtc)
        {
            Traffic.Dequeue();
        }

        foreach (var changes in new[] { Autostart, Security, SystemNamedModules, UserModules })
        {
            changes.RemoveAll(change => change.TimeUtc < cutoffUtc);
        }

        if (Personal.Count == 0)
        {
            PersonalOverflow = 0;
        }
    }

    public static AttributionQuality Weakest(AttributionQuality left, AttributionQuality right) => left < right ? left : right;

    private static DateTime Min(DateTime left, DateTime right) => left < right ? left : right;

    private static DateTime Max(DateTime left, DateTime right) => left > right ? left : right;

    private static void Remove<T>(Dictionary<string, T> entries, Func<T, bool> expired)
    {
        // Während der Aufzählung darf aus einem Dictionary entfernt werden.
        foreach (var (key, value) in entries)
        {
            if (expired(value))
            {
                entries.Remove(key);
            }
        }
    }
}
