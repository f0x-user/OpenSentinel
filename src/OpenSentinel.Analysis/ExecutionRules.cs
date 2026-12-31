using OpenSentinel.Core.Alerts;

namespace OpenSentinel.Analysis;

/// <summary>Wie Programme gestartet wurden, was sie laden und was sie am System ändern.</summary>
internal static class ExecutionRules
{
    private static readonly string[] DocumentApps =
    [
        "winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub", "visio", "acrord32", "acrobat",
        "foxitpdfreader", "sumatrapdf", "thunderbird",
    ];

    private static readonly string[] SystemNames =
    [
        "svchost", "lsass", "csrss", "services", "winlogon", "wininit", "smss", "explorer", "taskhostw", "runtimebroker",
        "spoolsv", "dllhost", "conhost",
    ];

    public static void Apply(RuleContext context)
    {
        foreach (var process in context.Members.Where(member => member.Key.CreatedUtc >= context.WindowStartUtc))
        {
            var parent = context.Parent(process);
            if (IsFromDocumentApp(context, process))
            {
                AddStart(context, IndicatorKind.InterpreterFromDocumentApp, process,
                    $"Aus der Dokumentanwendung {parent!.Name} wurde {Describe(process)} gestartet.", process.Info!.ParentAttribution);
            }

            if (process.Role == ProgramRole.Tool && parent?.Role == ProgramRole.Unfamiliar)
            {
                AddStart(context, IndicatorKind.InterpreterFromUnfamiliar, process,
                    $"Ein unbekanntes Programm hat {Describe(process)} gestartet.", process.Info!.ParentAttribution);
            }

            if (CommandPatterns.Find(process.ToolName, process.Info?.CommandLine) is { } pattern)
            {
                AddStart(context, IndicatorKind.HiddenCommand, process, $"Auffälliger Befehl: {pattern}.");
            }

            if (IsSystemNameElsewhere(context, process))
            {
                AddStart(context, IndicatorKind.SystemNameElsewhere, process,
                    $"Das Programm trägt den Namen der Windows-Komponente {process.Name}, liegt aber nicht im Windows-Ordner.");
            }
        }

        Modules(context);
    }

    public static bool IsExecutionCandidate(ProcessBehavior process) =>
        process.Role is ProgramRole.Tool or ProgramRole.Unfamiliar || SystemNames.Contains(process.Name);

    /// <summary>Ob ein Interpreter auf auffällige Weise gestartet oder aufgerufen wurde.</summary>
    public static bool HasInterpreterSign(RuleContext context) =>
        context.Findings.ContainsKey(IndicatorKind.InterpreterFromDocumentApp)
        || context.Findings.ContainsKey(IndicatorKind.InterpreterFromUnfamiliar)
        || context.Findings.ContainsKey(IndicatorKind.HiddenCommand);

    public static IEnumerable<ProcessBehavior> FromDocumentApp(RuleContext context) =>
        context.Members.Where(member => member.Key.CreatedUtc >= context.WindowStartUtc && IsFromDocumentApp(context, member));

    /// <summary>Autostart und Sicherheitseinstellungen. Bei nur vertrauten Programmen zählen sie nicht.</summary>
    public static void ApplyChanges(RuleContext context)
    {
        if (context.OnlyTrusted)
        {
            return;
        }

        Change(context, IndicatorKind.AutostartChange, member => member.Autostart,
            "Ein Eintrag für den automatischen Start wurde angelegt oder geändert.", StatementKind.Observation);
        Change(context, IndicatorKind.SecurityChange, member => member.Security,
            "Eine Sicherheitseinstellung wurde geändert.", StatementKind.Inference);
    }

    /// <summary>Entfernt Merkmale, die allein nicht zählen.</summary>
    public static void DropUnsupported(RuleContext context)
    {
        var findings = context.Findings;
        var module = findings.GetValueOrDefault(IndicatorKind.UnusualModule);
        var ownFolder = module is not null && IsFromOwnFolder(module.Process, module.Files[0]);
        var supported = findings.Keys.Any(indicator => (int)indicator >= (int)IndicatorKind.ManyPersonalFiles
            && indicator != IndicatorKind.HiddenCommand
            && !(indicator == IndicatorKind.UnusualModule && ownFolder));
        if (supported)
        {
            return;
        }

        findings.Remove(IndicatorKind.HiddenCommand);
        if (ownFolder)
        {
            findings.Remove(IndicatorKind.UnusualModule);
        }
    }

    private static bool IsFromOwnFolder(ProcessBehavior process, string module) =>
        process.Role is ProgramRole.Unfamiliar or ProgramRole.Trusted
        && process.Info?.ImagePath is { } image
        && Path.GetDirectoryName(image.AsSpan()).Equals(Path.GetDirectoryName(module.AsSpan()), StringComparison.OrdinalIgnoreCase);

    private static bool IsFromDocumentApp(RuleContext context, ProcessBehavior process) =>
        process.Role is ProgramRole.Tool or ProgramRole.Unfamiliar
        && context.Parent(process) is { } parent
        && DocumentApps.Contains(parent.Name);

    private static bool IsSystemNameElsewhere(RuleContext context, ProcessBehavior process) =>
        SystemNames.Contains(process.Name)
        && process.Info?.ImagePath is { } path
        && ProgramClassifier.IsPlainPath(path)
        && !ProgramClassifier.IsUnder(path, context.Settings.WindowsDirectory);

    private static string Describe(ProcessBehavior process) =>
        process.Role == ProgramRole.Tool ? $"der Interpreter {process.ToolName}" : "ein unbekanntes Programm";

    private static void AddStart(
        RuleContext context, IndicatorKind indicator, ProcessBehavior process, string text,
        Core.Processes.AttributionQuality attribution = Core.Processes.AttributionQuality.Exact)
    {
        // Die Mitglieder sind nach Startzeit geordnet: Es bleibt der früheste Treffer.
        if (!context.Findings.ContainsKey(indicator))
        {
            context.Add(new Finding(indicator, process, process.Key.CreatedUtc, process.Key.CreatedUtc, text) { Attribution = attribution });
        }
    }

    private static void Modules(RuleContext context)
    {
        var modules = context.Members
            .SelectMany(member => member.SystemNamedModules
                .Concat(member.ToolName is "rundll32" or "regsvr32" ? member.UserModules : [])
                .Where(module => module.TimeUtc >= context.WindowStartUtc
                    // Auch die Programmdatei selbst wird als Modul gemeldet.
                    && !module.Path.Equals(member.Info?.ImagePath, StringComparison.OrdinalIgnoreCase))
                .Select(module => (Process: member, Module: module)))
            // Zuerst die, die auch ohne weitere Merkmale zählen.
            .OrderBy(module => IsFromOwnFolder(module.Process, module.Module.Path))
            .ThenBy(module => module.Module.TimeUtc)
            .ThenBy(module => module.Module.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (modules.Length == 0)
        {
            return;
        }

        var (process, first) = modules[0];
        context.Add(new Finding(
            IndicatorKind.UnusualModule, process, first.TimeUtc, modules.Max(module => module.Module.TimeUtc),
            "Eine Bibliothek wurde von einem ungewöhnlichen Ort geladen.")
        {
            Kind = StatementKind.Inference,
            Files = [first.Path],
            FileCount = modules.Length,
            Attribution = first.Attribution,
        });
    }

    private static void Change(
        RuleContext context, IndicatorKind indicator, Func<ProcessBehavior, List<ChangeFact>> select, string text, StatementKind kind)
    {
        var changes = context.Members
            .SelectMany(member => select(member)
                .Where(change => change.TimeUtc >= context.WindowStartUtc)
                .Select(change => (Process: member, Change: change)))
            .OrderBy(change => change.Change.TimeUtc)
            .ThenBy(change => change.Change.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (changes.Length == 0)
        {
            return;
        }

        // Der letzte Eintrag, damit Ketten auch nach einer früheren Änderung erkannt werden.
        var (process, last) = changes[^1];
        context.Add(new Finding(indicator, process, changes[0].Change.TimeUtc, last.TimeUtc, text)
        {
            Kind = kind,
            Target = last.Path,
            Attribution = changes.Min(change => change.Change.Attribution),
        });
    }
}
