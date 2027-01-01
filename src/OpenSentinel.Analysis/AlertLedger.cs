using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Schreibt je Vorgang eine Warnung fort und fasst Wiederholungen zusammen. Die Stufe sinkt nur, wenn die
/// Programmprüfung nachträglich Vertrauen ergibt.
/// </summary>
internal sealed class AlertLedger
{
    public const int MaxPrograms = 1000;
    public const int MaxPerProgram = 10;
    public const int MaxSteps = 80;
    public const int MaxStepsPerIndicator = 5;

    public static readonly LocalText Downgraded = LocalText.Of("reason.downgraded");

    private static readonly TimeSpan ReportInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromHours(24);

    private readonly Dictionary<ProcessKey, State> _states = [];
    private readonly BoundedMap<string, List<State>> _byProgram = new(MaxPrograms);
    private readonly HashSet<State> _pending = [];

    public bool HasAlert(ProcessKey root) => _states.ContainsKey(root);

    /// <summary>Die Stufe der Warnung zum Vorgang, wenn es eine gibt.</summary>
    public RiskLevel? Level(ProcessKey root) => _states.TryGetValue(root, out var state) ? state.Current.Level : null;

    public void Forget(ProcessKey root)
    {
        if (_states.Remove(root, out var state) && state.Root == root)
        {
            _pending.Remove(state);
        }
    }

    /// <summary>Übernimmt den neuen Stand. <paramref name="role"/> liefert die heutige Einordnung eines Prozesses.</summary>
    public Alert? Update(ProcessKey root, Candidate candidate, Func<ProcessKey, ProgramRole?> role, DateTime nowUtc)
    {
        if (_states.TryGetValue(root, out var state) && state.Root != root)
        {
            if (Covers(state, candidate))
            {
                return null;
            }

            _states.Remove(root);
            state = null;
        }

        if (state is null)
        {
            return candidate.Alert.Level == RiskLevel.Information ? null : Open(root, candidate, role, nowUtc);
        }

        var current = state.Current;
        var next = candidate.Alert;
        if (next.Level < current.Level && IsCleared(state, candidate, role, nowUtc))
        {
            var source = next.Steps.Count > 0 ? next : current with { Level = next.Level, Score = next.Score };
            Replace(state, source with
            {
                Id = current.Id,
                CreatedUtc = current.CreatedUtc,
                Occurrences = current.Occurrences,
                Reason = LocalText.Sentences([.. source.Reason.Parts(), Downgraded]),
            }, candidate.Programs);
        }
        else if (next.Level > RiskLevel.Information)
        {
            var programs = candidate.Programs.Count > 0 ? state.Programs.Union(candidate.Programs).ToArray() : [];
            Replace(state, Merge(current, next), programs);
        }

        Remember(state, role);
        return Report(state, nowUtc);
    }

    /// <summary>Meldet zurückgehaltene Zahlen, sobald die Frist um ist, mit <paramref name="force"/> sofort.</summary>
    public IEnumerable<Alert> Due(DateTime nowUtc, bool force = false) =>
        _pending.Where(state => force || nowUtc - state.ReportedAtUtc >= ReportInterval).ToArray().Select(state => Emit(state, nowUtc));

    /// <summary>Senkt die Sicherheit und „kritisch“ auf „hoch“, wenn eine Lücke erst nach der Warnung bekannt wird.</summary>
    public IEnumerable<Alert> Gap(MonitoringGap gap, DateTime nowUtc)
    {
        foreach (var state in _states.Values.Distinct().ToArray())
        {
            var alert = state.Current;
            if (!alert.Caveats.Contains(AlertBuilder.GapCaveat) && AlertBuilder.HasLossGap([gap], alert.FirstUtc, alert.LastUtc))
            {
                state.Current = alert with
                {
                    Level = alert.Level == RiskLevel.Critical ? RiskLevel.High : alert.Level,
                    Confidence = alert.Confidence > Confidence.Low ? alert.Confidence - 1 : Confidence.Low,
                    Caveats = [.. alert.Caveats, AlertBuilder.GapCaveat],
                };
                yield return Emit(state, nowUtc);
            }
        }
    }

    private static HashSet<IndicatorKind> Indicators(Alert alert) =>
        [.. alert.Steps.Where(step => step.Indicator is not null).Select(step => step.Indicator!.Value)];

    // Herabgestuft wird nur, wenn sich jedes Programm, auf dem die Warnung beruht, als vertrauenswürdig herausstellt
    // und alle Belege noch in die neue Bewertung eingingen. Sonst ließe sich eine Warnung loswerden, indem man ein
    // signiertes Programm mitstartet oder abwartet.
    private static bool IsCleared(State state, Candidate candidate, Func<ProcessKey, ProgramRole?> role, DateTime nowUtc)
    {
        var contributors = Contributors(state.Current).ToArray();
        return contributors.Length > 0
            && candidate.WindowStartUtc <= state.Current.FirstUtc
            && nowUtc - state.Current.FirstUtc < BehaviorAnalyzer.Retention
            && contributors.All(key => role(key) is ProgramRole.Protected or ProgramRole.Trusted or ProgramRole.Tool)
            && contributors.Any(key => state.Roles.GetValueOrDefault(key) is ProgramRole.Unknown or ProgramRole.Unfamiliar);
    }

    private static IEnumerable<ProcessKey> Contributors(Alert alert) =>
        alert.Steps.Where(step => step.Indicator is not null).Select(step => step.Process).OfType<ProcessKey>().Distinct();

    private static void Remember(State state, Func<ProcessKey, ProgramRole?> role)
    {
        // Die erste Einordnung bleibt stehen, bis die Warnung herabgestuft ist: Prüfungen enden nacheinander.
        foreach (var key in Contributors(state.Current))
        {
            state.Roles.TryAdd(key, role(key) ?? ProgramRole.Unknown);
        }
    }

    // Verlassen Fakten das Fenster, schrumpft die Warnung nicht. Merkmale, die nie gemeinsam im Fenster lagen, kommen
    // ohne Punkte hinzu, damit nichts still verloren geht.
    private static Alert Merge(Alert current, Alert next)
    {
        var (main, other) = next.Level > current.Level || (next.Level == current.Level && next.Score >= current.Score)
            ? (next, current)
            : (current, next);
        var steps = main.Steps.ToList();
        foreach (var step in other.Steps)
        {
            if (step.Indicator is not { } indicator)
            {
                if (steps.Count < MaxSteps && !steps.Any(known => known.Indicator is null && known.Process == step.Process && known.Text == step.Text))
                {
                    steps.Add(step);
                }

                continue;
            }

            var index = steps.FindIndex(known => known.Indicator == indicator && known.Target == step.Target);
            if (index >= 0)
            {
                var known = steps[index];
                if (step.FileCount > known.FileCount || (step.Bytes ?? 0) > (known.Bytes ?? 0))
                {
                    steps[index] = step with { Points = known.Points };
                }
            }
            else if (steps.Count < MaxSteps && steps.Count(known => known.Indicator == indicator) < MaxStepsPerIndicator)
            {
                steps.Add(step with { Points = 0 });
            }
        }

        var added = Indicators(other).Except(Indicators(main)).Order().Select(AlertBuilder.Label).ToArray();
        // Alles ab dem früheren Nachtrag wird neu gebildet.
        LocalText[] reason = [.. main.Reason.Parts().TakeWhile(part => part.Value != AlertBuilder.AdditionalId)];
        return main with
        {
            Id = current.Id,
            CreatedUtc = current.CreatedUtc,
            Occurrences = current.Occurrences,
            FirstUtc = current.FirstUtc < next.FirstUtc ? current.FirstUtc : next.FirstUtc,
            LastUtc = current.LastUtc > next.LastUtc ? current.LastUtc : next.LastUtc,
            Reason = LocalText.Sentences(Extra(main, added) is { Count: > 0 } extra
                ? [.. reason, LocalText.Of(AlertBuilder.AdditionalId, LocalText.List(extra))]
                : reason),
            Steps = [.. steps.OrderBy(step => step.Kind == StatementKind.Hypothesis).ThenBy(step => step.TimeUtc)],
        };

        // Früher Ergänztes steht schon mit 0 Punkten in der Zeitleiste.
        static IReadOnlyList<LocalText> Extra(Alert main, LocalText[] added) => [.. main.Steps
            .Where(step => step.Indicator is not null)
            .GroupBy(step => step.Indicator!.Value)
            .Where(group => group.All(step => step.Points == 0))
            .Select(group => AlertBuilder.Label(group.Key))
            .Concat(added)];
    }

    private static bool Grew(Alert reported, Alert current) =>
        current.LastUtc > reported.LastUtc
        || current.Steps.Sum(step => step.FileCount) > reported.Steps.Sum(step => step.FileCount)
        || current.Steps.Sum(step => step.Bytes ?? 0) > reported.Steps.Sum(step => step.Bytes ?? 0);

    private Alert? Open(ProcessKey root, Candidate candidate, Func<ProcessKey, ProgramRole?> role, DateTime nowUtc)
    {
        if (candidate.Programs is [var program, ..]
            && _byProgram.TryGetValue(program, out var earlier)
            && earlier.Find(entry => nowUtc - entry.Current.LastUtc <= RepeatWindow && Covers(entry, candidate)) is { } known)
        {
            _states[root] = known;
            var last = candidate.Alert.LastUtc > known.Current.LastUtc ? candidate.Alert.LastUtc : known.Current.LastUtc;
            known.Current = known.Current with { Occurrences = known.Current.Occurrences + 1, LastUtc = last };
            return Emit(known, nowUtc);
        }

        var state = new State(root, candidate.Alert);
        _states[root] = state;
        Replace(state, candidate.Alert, candidate.Programs);
        Remember(state, role);
        return Emit(state, nowUtc);
    }

    // Ein Vorgang wächst schrittweise. Solange er nichts zeigt, was die frühere Warnung derselben Programme nicht
    // schon enthält, ist er eine Wiederholung; danach bekommt er eine eigene Warnung.
    private static bool Covers(State known, Candidate candidate) =>
        candidate.Programs.Count > 0
        && candidate.Programs.All(known.Programs.Contains)
        && candidate.Alert.Level <= known.Current.Level
        && Indicators(candidate.Alert).IsSubsetOf(Indicators(known.Current))
        && Targets(candidate.Alert).IsSubsetOf(Targets(known.Current));

    private static HashSet<string> Targets(Alert alert) =>
        alert.Steps.Select(step => step.Target).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);

    private void Replace(State state, Alert alert, IReadOnlyList<string> programs)
    {
        state.Current = alert;
        state.Programs = programs;
        if (programs is not [var program, ..])
        {
            return;
        }

        if (!_byProgram.TryGetValue(program, out var alerts))
        {
            alerts = [];
        }

        alerts.Remove(state);
        if (alerts.Count >= MaxPerProgram)
        {
            alerts.RemoveAt(0);
        }

        alerts.Add(state);
        _byProgram.Set(program, alerts, out _);
    }

    private Alert? Report(State state, DateTime nowUtc)
    {
        var current = state.Current;
        var reported = state.Reported!;
        if (current.Level != reported.Level || current.Confidence != reported.Confidence
            || !Indicators(current).SetEquals(Indicators(reported)))
        {
            return Emit(state, nowUtc);
        }

        if (!Grew(reported, current))
        {
            return null;
        }

        if (nowUtc - state.ReportedAtUtc >= ReportInterval)
        {
            return Emit(state, nowUtc);
        }

        _pending.Add(state);
        return null;
    }

    private Alert Emit(State state, DateTime nowUtc)
    {
        _pending.Remove(state);
        state.ReportedAtUtc = nowUtc;
        return state.Reported = state.Current;
    }

    private sealed class State(ProcessKey root, Alert current)
    {
        public ProcessKey Root { get; } = root;

        public Alert Current { get; set; } = current;

        public Alert? Reported { get; set; }

        public DateTime ReportedAtUtc { get; set; }

        public IReadOnlyList<string> Programs { get; set; } = [];

        /// <summary>Einordnung, als der Prozess zum ersten Mal zur Warnung beitrug.</summary>
        public Dictionary<ProcessKey, ProgramRole> Roles { get; } = [];
    }
}
