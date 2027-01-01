using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>Zugriffe auf Dateien: viele persönliche Dateien, Zugangsdaten, Archive.</summary>
internal static class DataRules
{
    public const int ManyFiles = 20;
    public const int FilesBeforeArchive = 5;

    private static readonly TimeSpan ManyFilesSpan = TimeSpan.FromMinutes(2);

    // Der Dateiname allein ist leicht zu wählen; auch der Unterzeichner muss zum Browser passen.
    private static readonly (string Folder, string[] Owners, string Signer)[] BrowserStores =
    [
        (@"\Google\Chrome\User Data\", ["chrome"], "Google"),
        (@"\Microsoft\Edge\User Data\", ["msedge", "msedgewebview2"], "Microsoft"),
        (@"\BraveSoftware\Brave-Browser\User Data\", ["brave"], "Brave"),
        (@"\Mozilla\Firefox\Profiles\", ["firefox"], "Mozilla"),
    ];

    private static readonly string[] WindowsStores = [@"\Microsoft\Credentials\", @"\Microsoft\Vault\", @"\Microsoft\Protect\"];

    private static readonly string[] WindowsStoreFiles = [@"\System32\config\SAM", @"\System32\config\SECURITY", @"\ntds.dit"];

    public static void Apply(RuleContext context)
    {
        ManyPersonalFiles(context);
        CredentialAccess(context);
        ArchiveAfterRead(context);
    }

    /// <summary>Gelesene persönliche Dateien und fremde Zugangsdaten im Fenster.</summary>
    public static IEnumerable<(ProcessBehavior Process, string Path, ReadFact Read)> Reads(RuleContext context) =>
        PersonalReads(context).Concat(CredentialReads(context));

    private static IEnumerable<(ProcessBehavior Process, string Path, ReadFact Read)> PersonalReads(RuleContext context) =>
        context.Members.SelectMany(member => member.Personal
            .Where(read => read.Value.LastUtc >= context.WindowStartUtc)
            .Select(read => (member, read.Key, read.Value)));

    private static IEnumerable<(ProcessBehavior Process, string Path, ReadFact Read)> CredentialReads(RuleContext context) =>
        context.Members.SelectMany(member => member.Credentials
            .Where(read => read.Value.LastUtc >= context.WindowStartUtc && CountsAsForeign(context, member, read.Key))
            .Select(read => (member, read.Key, read.Value)));

    private static bool CountsAsForeign(RuleContext context, ProcessBehavior process, string path)
    {
        if (process.Role == ProgramRole.Protected)
        {
            return false;
        }

        return IsForeignStore(process, path)
            ?? (process.Role == ProgramRole.Unfamiliar
                || (process.Role == ProgramRole.Tool && ExecutionRules.HasInterpreterSign(context)));
    }

    /// <summary>
    /// Ob ein Browser- oder Windows-Speicher dem Prozess fremd ist; <see langword="null"/> bei anderen
    /// Zugangsdaten. Geschützte Programme prüft nur der Vergleich je Programm: Bei ihnen genügt ohne gültige
    /// Signaturprüfung der Name.
    /// </summary>
    public static bool? IsForeignStore(ProcessBehavior process, string path)
    {
        foreach (var (folder, owners, signer) in BrowserStores)
        {
            if (path.Contains(folder, StringComparison.OrdinalIgnoreCase))
            {
                if (process.Role is not (ProgramRole.Trusted or ProgramRole.Protected) || !owners.Contains(process.Name))
                {
                    return true;
                }

                var inspection = process.Info?.Inspection;
                return !(process.Role == ProgramRole.Protected && inspection?.SignatureStatus != SignatureStatus.Valid)
                    && inspection?.Signer?.Contains(signer, StringComparison.OrdinalIgnoreCase) != true;
            }
        }

        return WindowsStores.Any(store => path.Contains(store, StringComparison.OrdinalIgnoreCase))
            || WindowsStoreFiles.Any(file => path.EndsWith(file, StringComparison.OrdinalIgnoreCase))
                ? true
                : null;
    }

    private static void ManyPersonalFiles(RuleContext context)
    {
        var reads = PersonalReads(context).ToArray();
        if (ManyReached(reads) is not { } reached)
        {
            return;
        }

        var files = reads.Select(read => read.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var id = reads.Any(read => read.Process.PersonalOverflow > 0) ? "step.manyFilesAtLeast" : "step.manyFiles";
        context.Add(new Finding(
            IndicatorKind.ManyPersonalFiles, reached.Process, reached.TimeUtc, reads.Max(read => read.Read.LastUtc),
            LocalText.Of(id, LocalText.Literal($"{files.Length}")))
        {
            Files = Finding.Examples(files),
            FileCount = files.Length,
            Attribution = reads.Min(read => read.Read.Attribution),
        });
    }

    /// <summary>Wann zuerst viele verschiedene persönliche Dateien in kurzer Zeit gelesen waren.</summary>
    public static (ProcessBehavior Process, DateTime TimeUtc)? ManyReached(
        IReadOnlyCollection<(ProcessBehavior Process, string Path, ReadFact Read)> reads)
    {
        // Erster und letzter Zugriff, damit auch ein erneutes Durchlesen auffällt.
        var events = reads
            .SelectMany(read => new[] { (Time: read.Read.FirstUtc, read.Path, read.Process), (Time: read.Read.LastUtc, read.Path, read.Process) })
            .Distinct()
            .OrderBy(e => e.Time)
            .ThenBy(e => e.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var inSpan = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var left = 0;
        foreach (var current in events)
        {
            inSpan[current.Path] = inSpan.GetValueOrDefault(current.Path) + 1;
            while (current.Time - events[left].Time > ManyFilesSpan)
            {
                var path = events[left++].Path;
                if (--inSpan[path] == 0)
                {
                    inSpan.Remove(path);
                }
            }

            if (inSpan.Count >= ManyFiles)
            {
                return (current.Process, current.Time);
            }
        }

        return null;
    }

    private static void CredentialAccess(RuleContext context)
    {
        var reads = CredentialReads(context).OrderBy(read => read.Read.FirstUtc).ThenBy(read => read.Path, StringComparer.OrdinalIgnoreCase).ToArray();
        if (reads.Length == 0)
        {
            return;
        }

        var files = reads.Select(read => read.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        context.Add(new Finding(
            IndicatorKind.CredentialAccess, reads[0].Process, reads[0].Read.FirstUtc, reads.Max(read => read.Read.LastUtc),
            LocalText.Of("step.credentials"))
        {
            Files = Finding.Examples(files),
            FileCount = files.Length,
            Attribution = reads.Min(read => read.Read.Attribution),
        });
    }

    private static void ArchiveAfterRead(RuleContext context)
    {
        // Je Datei der früheste Lesezugriff.
        var reads = Reads(context)
            .GroupBy(read => read.Path, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.MinBy(read => read.Read.FirstUtc).Read)
            .OrderBy(read => read.FirstUtc)
            .ToArray();
        if (reads.Length < FilesBeforeArchive)
        {
            return;
        }

        var enough = reads[FilesBeforeArchive - 1].FirstUtc;
        var archives = context.Members
            .SelectMany(member => member.WrittenArchives.Select(archive => (Process: member, Path: archive.Key, Archive: archive.Value)))
            // Gepackt wird während des Schreibens: Angelegt wird das Archiv oft schon vor dem Lesen.
            .Where(archive => archive.Archive.LastUtc >= context.WindowStartUtc && archive.Archive.LastUtc >= enough)
            .OrderBy(archive => archive.Archive.FirstUtc)
            .ThenBy(archive => archive.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (archives.Length == 0)
        {
            return;
        }

        var first = archives[0];
        var time = first.Archive.FirstUtc > enough ? first.Archive.FirstUtc : enough;
        var attribution = reads.Take(FilesBeforeArchive).Select(read => read.Attribution)
            .Concat(archives.Select(archive => archive.Archive.Attribution))
            .Min();
        context.Add(new Finding(
            IndicatorKind.ArchiveAfterRead, first.Process, time, archives.Max(archive => archive.Archive.LastUtc),
            LocalText.Of("step.archive"))
        {
            Files = Finding.Examples(archives.Select(archive => archive.Path)),
            FileCount = archives.Length,
            Bytes = archives.Sum(archive => archive.Archive.Bytes),
            Attribution = attribution,
        });

        Handover(context, archives);
    }

    private static void Handover(RuleContext context, (ProcessBehavior Process, string Path, ArchiveFact Archive)[] archives)
    {
        var readers = context.Members
            .SelectMany(member => member.ReadArchives.Keys.Select(path => (Path: path, Member: member)))
            .ToLookup(entry => entry.Path, entry => entry.Member, StringComparer.OrdinalIgnoreCase);
        foreach (var (writer, path, archive) in archives)
        {
            var reader = readers[path]
                .Where(member => member.Key != writer.Key && member.ReadArchives.TryGetValue(path, out var read)
                    && read.FirstUtc >= archive.FirstUtc && read.FirstUtc - archive.FirstUtc <= OperationBuilder.ArchiveLink)
                .MinBy(member => member.ReadArchives[path].FirstUtc);
            if (reader is null)
            {
                continue;
            }

            var read = reader.ReadArchives[path];
            context.Add(new Finding(
                IndicatorKind.ArchiveHandover, reader, read.FirstUtc, read.LastUtc, LocalText.Of("step.handover"))
            {
                Files = [path],
                FileCount = 1,
                Attribution = read.Attribution,
            });
            return;
        }
    }
}
