using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>Verbindungen zu Adressen im Internet.</summary>
internal static class NetworkRules
{
    public const long UploadBytes = 1024 * 1024;
    public const long SmallUploadBytes = 2048;
    public const long LargeUploadBytes = 10 * 1024 * 1024;
    public const int ManyAddresses = 20;

    private static readonly TimeSpan ManyAddressesSpan = TimeSpan.FromMinutes(5);
    private static readonly string[] Browsers = ["chrome", "msedge", "msedgewebview2", "brave", "firefox"];

    // Senden bekanntermaßen nach jedem Aufruf kleine Mengen Telemetrie. Bewusst kurz: Jedes weitere Programm hier
    // wäre ein Weg, übergebene Daten unauffälliger zu versenden.
    private static readonly string[] TelemetrySenders = ["dotnet"];

    public static void Apply(RuleContext context)
    {
        var traffic = context.Members
            .SelectMany(member => member.Traffic.Where(t => t.ToUtc >= context.WindowStartUtc).Select(t => (Process: member, Traffic: t)))
            .OrderBy(t => t.Traffic.ToUtc)
            .ThenBy(t => t.Traffic.Target, StringComparer.Ordinal)
            .ToArray();
        var contacts = context.Members
            .SelectMany(member => member.Contacts.Values.Where(c => c.LastUtc >= context.WindowStartUtc).Select(c => (Process: member, Contact: c)))
            .OrderBy(c => c.Contact.FirstUtc)
            .ThenBy(c => c.Contact.Address, StringComparer.Ordinal)
            .ToArray();

        UploadAfterRead(context, traffic);
        LargeUpload(context, traffic);
        NewDestination(context, traffic, contacts);
        WithoutDomain(context, contacts);
        AfterInterpreter(context, contacts);
    }

    private static void UploadAfterRead(RuleContext context, (ProcessBehavior Process, TrafficFact Traffic)[] traffic)
    {
        if (!context.Findings.ContainsKey(IndicatorKind.ManyPersonalFiles)
            && !context.Findings.ContainsKey(IndicatorKind.CredentialAccess)
            && !context.Findings.ContainsKey(IndicatorKind.ArchiveAfterRead))
        {
            return;
        }

        var reads = DataRules.Reads(context).ToArray();
        var firstRead = reads.Min(read => read.Read.FirstUtc);
        var archived = context.Findings.GetValueOrDefault(IndicatorKind.ArchiveAfterRead)?.Bytes ?? 0;
        var compare = archived > 0 ? archived : reads.Sum(read => read.Read.Bytes);
        bool Enough(long sent) => sent >= UploadBytes || (sent >= SmallUploadBytes && compare > 0 && sent >= compare / 4.0);

        var after = traffic.Where(t => t.Traffic.Sent > 0 && t.Traffic.ToUtc >= firstRead).ToArray();
        var total = after.Sum(t => t.Traffic.Sent);
        if (!Enough(total))
        {
            return;
        }

        // Unklar ist die Reihenfolge nur, wenn es ohne die überlappenden Zeiträume nicht reicht.
        var certain = after.Where(t => t.Traffic.FromUtc >= firstRead).ToArray();
        var ambiguous = !Enough(certain.Sum(t => t.Traffic.Sent));
        var used = ambiguous ? after : certain;
        var (target, process, sent) = Strongest(used);

        long reached = 0;
        var time = used.First(t => Enough(reached += t.Traffic.Sent)).Traffic.ToUtc;
        context.Add(new Finding(
            IndicatorKind.UploadAfterRead, process, time, used[^1].Traffic.ToUtc,
            ambiguous
                ? "Daten an eine Adresse im Internet gesendet; ob nach dem ersten Lesen, ist nicht eindeutig."
                : "Nach dem Lesen Daten an eine Adresse im Internet gesendet.")
        {
            Kind = ambiguous ? StatementKind.Inference : StatementKind.Observation,
            Target = target,
            Bytes = used.Sum(t => t.Traffic.Sent),
            Ambiguous = ambiguous,
            LikelyTelemetry = used.Sum(t => t.Traffic.Sent) < UploadBytes && used.All(t => IsTelemetrySender(t.Process)),
            Attribution = used.Min(t => t.Traffic.Attribution),
        });
    }

    /// <summary>Bekanntes Programm aus einem geschützten Ordner, das selbst keine der Daten gelesen hat.</summary>
    private static bool IsTelemetrySender(ProcessBehavior process) =>
        process.Role == ProgramRole.Protected && TelemetrySenders.Contains(process.Name)
        && process.Personal.Count == 0 && process.Credentials.Count == 0 && process.ReadArchives.Count == 0;

    private static (string Target, ProcessBehavior Process, long Sent) Strongest(
        IEnumerable<(ProcessBehavior Process, TrafficFact Traffic)> traffic) =>
        traffic.GroupBy(t => (t.Traffic.Target, t.Process))
            .Select(group => (group.Key.Target, group.Key.Process, Sent: group.Sum(t => t.Traffic.Sent)))
            .OrderByDescending(group => group.Sent)
            .ThenBy(group => group.Target, StringComparer.Ordinal)
            .First();

    private static void LargeUpload(RuleContext context, (ProcessBehavior Process, TrafficFact Traffic)[] traffic)
    {
        var sent = traffic.Sum(t => t.Traffic.Sent);
        if (sent < LargeUploadBytes || sent <= 2 * traffic.Sum(t => t.Traffic.Received))
        {
            return;
        }

        var (target, process, _) = Strongest(traffic.Where(t => t.Traffic.Sent > 0));
        long reached = 0;
        var time = traffic.First(t => (reached += t.Traffic.Sent) >= LargeUploadBytes).Traffic.ToUtc;
        context.Add(new Finding(
            IndicatorKind.LargeUpload, process, time, traffic[^1].Traffic.ToUtc, "Viele Daten gesendet und wenig empfangen.")
        {
            Target = target,
            Bytes = sent,
            Attribution = traffic.Where(t => t.Traffic.Sent > 0).Min(t => t.Traffic.Attribution),
        });
    }

    private static void NewDestination(
        RuleContext context,
        (ProcessBehavior Process, TrafficFact Traffic)[] traffic,
        (ProcessBehavior Process, Contact Contact)[] contacts)
    {
        var known = contacts
            .Where(c => c.Process.Role != ProgramRole.Protected && c.Process.Info?.ImagePath is not null)
            .GroupBy(c => (Path: c.Process.Info!.ImagePath!.ToLowerInvariant(), Target: c.Contact.Target.ToLowerInvariant()));
        var sentTo = traffic
            .GroupBy(t => (Path: t.Process.Info?.ImagePath?.ToLowerInvariant(), Target: t.Traffic.Target.ToLowerInvariant()))
            .ToDictionary(group => group.Key, group => group.Sum(t => t.Traffic.Sent));
        foreach (var group in known)
        {
            var (process, contact) = group.First();
            var first = context.Baseline.Record(BaselineKind.Destination, group.Key.Path, group.Key.Target, contact.FirstUtc);
            var last = group.Max(c => c.Contact.LastUtc);
            context.Baseline.Record(BaselineKind.Destination, group.Key.Path, group.Key.Target, last);
            var sent = sentTo.GetValueOrDefault((group.Key.Path, group.Key.Target));
            if (first < contact.FirstUtc || sent == 0 || !context.Baseline.IsLearningOver(context.NowUtc)
                || context.Findings.ContainsKey(IndicatorKind.NewDestination))
            {
                continue;
            }

            context.Add(new Finding(
                IndicatorKind.NewDestination, process, contact.FirstUtc, last, "Dieses Programm hatte das Ziel noch nie angesprochen.")
            {
                Kind = StatementKind.Inference,
                Target = contact.Target,
                Bytes = sent,
                Attribution = group.Min(c => c.Contact.Attribution),
            });
        }
    }

    private static void WithoutDomain(RuleContext context, (ProcessBehavior Process, Contact Contact)[] contacts)
    {
        var direct = contacts
            .Where(c => c.Contact.HostName is null && c.Contact.Outbound
                && c.Process.Key.CreatedUtc > context.StartUtc
                && c.Process.Role != ProgramRole.Protected
                && !(c.Process.Role != ProgramRole.Unfamiliar && Browsers.Contains(c.Process.Name)))
            .ToArray();
        if (direct.Length == 0)
        {
            return;
        }

        var (process, contact) = direct[0];
        context.Add(new Finding(
            IndicatorKind.NoDomain, process, contact.FirstUtc, direct.Max(c => c.Contact.LastUtc),
            "Verbindung direkt zu einer Adresse, ohne bekannten Domainnamen.")
        {
            Target = contact.Target,
            Attribution = direct.Min(c => c.Contact.Attribution),
        });

        var inSpan = new Dictionary<string, int>();
        var left = 0;
        foreach (var current in direct)
        {
            inSpan[current.Contact.Address] = inSpan.GetValueOrDefault(current.Contact.Address) + 1;
            while (current.Contact.FirstUtc - direct[left].Contact.FirstUtc > ManyAddressesSpan)
            {
                var address = direct[left++].Contact.Address;
                if (--inSpan[address] == 0)
                {
                    inSpan.Remove(address);
                }
            }

            if (inSpan.Count >= ManyAddresses)
            {
                context.Add(new Finding(
                    IndicatorKind.ManyDestinations, current.Process, current.Contact.FirstUtc, direct.Max(c => c.Contact.LastUtc),
                    $"Verbindungen zu vielen verschiedenen Adressen ohne Domainnamen: {direct.Select(c => c.Contact.Address).Distinct().Count()}.")
                {
                    Attribution = direct.Min(c => c.Contact.Attribution),
                });
                return;
            }
        }
    }

    private static void AfterInterpreter(RuleContext context, (ProcessBehavior Process, Contact Contact)[] contacts)
    {
        var interpreters = ExecutionRules.FromDocumentApp(context).Select(process => process.Key).ToHashSet();
        if (interpreters.Count == 0)
        {
            return;
        }

        bool Descends(ProcessBehavior? process)
        {
            for (var depth = 0; process is not null && depth <= OperationBuilder.MaxDepth; depth++)
            {
                if (interpreters.Contains(process.Key))
                {
                    return true;
                }

                process = context.Parent(process);
            }

            return false;
        }

        var after = contacts.Where(c => c.Contact.LastUtc >= c.Process.Key.CreatedUtc && Descends(c.Process)).ToArray();
        if (after.Length == 0)
        {
            return;
        }

        var (sender, contact) = after[0];
        context.Add(new Finding(
            IndicatorKind.ExternalContactAfterInterpreter, sender, contact.FirstUtc, after.Max(c => c.Contact.LastUtc),
            "Der aus einer Dokumentanwendung gestartete Ablauf hat eine Verbindung ins Internet aufgebaut.")
        {
            Target = contact.Target,
            Attribution = after.Min(c => c.Contact.Attribution),
        });
    }
}
