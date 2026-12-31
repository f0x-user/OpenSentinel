using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.Analysis;

/// <summary>
/// Schreibt je Vorgang eine Warnung fort und fasst Wiederholungen zusammen. Die Stufe sinkt nur, wenn die
/// Programmprüfung nachträglich Vertrauen ergibt.
/// </summary>
internal sealed class AlertLedger
{
    public const int MaxPrograms = 1000;
    public const int MaxPerProgram = 10;
    public const string Downgraded = "Nach Abschluss der Programmprüfung herabgestuft.";

    private static readonly TimeSpan ReportInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromHours(24);

    private readonly Dictionary<ProcessKey, State> _states = [];
    private readonly BoundedMap<string, List<State>> _byProgram = new(MaxPrograms);
    private readonly HashSet<State> _pending = [];

    public bool HasAlert(ProcessKey root) => _states.ContainsKey(root);

    public void Forget(ProcessKey root)
    {
        if (_states.Remove(root, out var state) && state.Root == root)
        {
            _pending.Remove(state);
        }
    }

    /// <summary>Übernimmt den neuen Stand. <paramref name="roles"/> sind die Einordnungen der Mitglieder.</summary>
    public Alert? Update(ProcessKey root, Candidate candidate, IReadOnlyDictionary<ProcessKey, ProgramRole> roles, DateTime nowUtc)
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
            return candidate.Alert.Level == RiskLevel.Information ? null : Open(root, candidate, roles, nowUtc);
        }

        var trusted = roles.Any(role => state.Roles.TryGetValue(role.Key, out var before)
            && before is ProgramRole.Unknown or ProgramRole.Unfamiliar
            && role.Value is ProgramRole.Protected or ProgramRole.Trusted or ProgramRole.Tool);
        foreach (var (key, role) in roles)
        {
            state.Roles[key] = role;
        }

        var current = state.Current;
        var next = candidate.Alert;
        if (trusted && next.Level < current.Level)
        {
            var source = next.Steps.Count > 0 ? next : current with { Level = next.Level, Score = next.Score };
            Replace(state, source with
            {
                Id = current.Id,
                CreatedUtc = current.CreatedUtc,
                Occurrences = current.Occurrences,
                Reason = $"{source.Reason} {Downgraded}",
            }, candidate.Programs);
        }
        else if (next.Level > current.Level || (next.Level == current.Level && Indicators(next).IsSupersetOf(Indicators(current))))
        {
            Replace(state, Merge(current, next), candidate.Programs);
        }

        return Report(state, nowUtc);
    }

    /// <summary>Meldet zurückgehaltene Zahlen, sobald die Frist um ist.</summary>
    public IEnumerable<Alert> Due(DateTime nowUtc) =>
        _pending.Where(state => nowUtc - state.ReportedAtUtc >= ReportInterval).ToArray().Select(state => Emit(state, nowUtc));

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

    // Verlassen Fakten das Fenster, sollen die Zahlen nicht schrumpfen.
    private static Alert Merge(Alert current, Alert next)
    {
        var known = current.Steps.Where(step => step.Indicator is not null).ToDictionary(step => step.Indicator!.Value);
        var steps = next.Steps.Select(step =>
            step.Indicator is { } indicator && known.TryGetValue(indicator, out var before)
                && (before.FileCount > step.FileCount || (before.Bytes ?? 0) > (step.Bytes ?? 0))
                ? before
                : step).ToArray();
        return next with
        {
            Id = current.Id,
            CreatedUtc = current.CreatedUtc,
            Occurrences = current.Occurrences,
            FirstUtc = current.FirstUtc < next.FirstUtc ? current.FirstUtc : next.FirstUtc,
            LastUtc = current.LastUtc > next.LastUtc ? current.LastUtc : next.LastUtc,
            Steps = steps,
        };
    }

    private static bool Grew(Alert reported, Alert current) =>
        current.LastUtc > reported.LastUtc
        || current.Steps.Sum(step => step.FileCount) > reported.Steps.Sum(step => step.FileCount)
        || current.Steps.Sum(step => step.Bytes ?? 0) > reported.Steps.Sum(step => step.Bytes ?? 0);

    private Alert? Open(ProcessKey root, Candidate candidate, IReadOnlyDictionary<ProcessKey, ProgramRole> roles, DateTime nowUtc)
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

        var state = new State(root, candidate.Alert, new Dictionary<ProcessKey, ProgramRole>(roles));
        _states[root] = state;
        Replace(state, candidate.Alert, candidate.Programs);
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

    private sealed class State(ProcessKey root, Alert current, Dictionary<ProcessKey, ProgramRole> roles)
    {
        public ProcessKey Root { get; } = root;

        public Alert Current { get; set; } = current;

        public Alert? Reported { get; set; }

        public DateTime ReportedAtUtc { get; set; }

        public IReadOnlyList<string> Programs { get; set; } = [];

        public Dictionary<ProcessKey, ProgramRole> Roles { get; } = roles;
    }
}
