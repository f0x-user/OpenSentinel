using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Text;

namespace OpenSentinel.Analysis;

/// <summary>
/// Schreibt die Warnungen je Programm fort. Ihre Kennung ist fest; nach einem Neustart wird auf dem
/// gespeicherten Stand aufgesetzt. Stufe und Merkmale sinken nie, Wiederholungen werden höchstens stündlich
/// gemeldet.
/// </summary>
/// <param name="stored">Liest eine gespeicherte Warnung.</param>
internal sealed class ProgramLedger(Func<Guid, Alert?>? stored)
{
    public const int MaxStates = 2000;
    public const int MaxDestinationSteps = 20;
    public const string OneDestination = "reason.program.destination";
    public const string ManyDestinations = "reason.program.destinations";

    // So viele der frühesten Ziele lassen sich nicht verdrängen.
    private const int KeptDestinations = 10;

    private static readonly TimeSpan ReportInterval = TimeSpan.FromHours(1);

    private readonly BoundedMap<Guid, State> _states = new(MaxStates);
    private readonly HashSet<State> _pending = [];

    public Alert? Update(Alert next, DateTime nowUtc)
    {
        if (!_states.TryGetValue(next.Id, out var state))
        {
            var saved = stored?.Invoke(next.Id);
            state = new State(saved ?? next) { ReportedAtUtc = nowUtc };
            if (_states.Set(next.Id, state, out var evicted))
            {
                _pending.Remove(evicted);
            }

            if (saved is null)
            {
                return state.Current;
            }
        }
        else
        {
            _states.Set(next.Id, state, out _);
        }

        var current = state.Current;
        // Dieselben Fakten erneut zu bewerten ist keine Wiederholung.
        var repeated = next.LastUtc > current.LastUtc;
        var merged = Merge(current, next, repeated);
        state.Current = merged;
        // Eine Information gibt es je Programm nur einmal; auch neue Merkmale warten dort bis zur Frist.
        if (merged.Level > current.Level
            || (merged.Level > RiskLevel.Information && !Features(merged).IsSubsetOf(Features(current))))
        {
            return Emit(state, nowUtc);
        }

        if (repeated || !Features(merged).IsSubsetOf(Features(current)))
        {
            _pending.Add(state);
        }

        return _pending.Contains(state) && nowUtc - state.ReportedAtUtc >= ReportInterval ? Emit(state, nowUtc) : null;
    }

    /// <summary>Meldet Zurückgehaltenes, sobald die Frist um ist, mit <paramref name="force"/> sofort.</summary>
    public IEnumerable<Alert> Due(DateTime nowUtc, bool force) =>
        [.. _pending.Where(state => force || nowUtc - state.ReportedAtUtc >= ReportInterval).ToArray().Select(state => Emit(state, nowUtc))];

    private static HashSet<(IndicatorKind?, string?)> Features(Alert alert) =>
        [.. alert.Steps.Where(step => step.Indicator is not null).Select(Feature)];

    // Ziele zählen gekürzt: Wechselnde Servernamen sind kein neues Merkmal.
    private static (IndicatorKind?, string?) Feature(AlertStep step) =>
        (step.Indicator, step.Target is { } target ? DestinationName.ShortenOrAddress(target) : null);

    private static Alert Merge(Alert current, Alert next, bool repeated)
    {
        var steps = current.Steps.ToList();
        foreach (var step in next.Steps)
        {
            var index = steps.FindIndex(known => Feature(known) == Feature(step));
            if (index >= 0)
            {
                var known = steps[index];
                // Der frühere Zeitpunkt bleibt, die Angaben wachsen mit.
                if (step.Indicator is not null && (step.FileCount > known.FileCount || (step.Bytes ?? 0) > (known.Bytes ?? 0)))
                {
                    steps[index] = step with { TimeUtc = known.TimeUtc };
                }
            }
            else if (step.Indicator == IndicatorKind.NewDestination
                && steps.Count(known => known.Indicator == step.Indicator) >= MaxDestinationSteps)
            {
                // Sonst könnten viele kleine Übertragungen die Plätze besetzen und eine spätere große verbergen.
                var weakest = steps.Where(known => known.Indicator == step.Indicator)
                    .OrderBy(known => known.TimeUtc)
                    .Skip(KeptDestinations)
                    .MinBy(known => known.Bytes ?? 0)!;
                if ((step.Bytes ?? 0) > (weakest.Bytes ?? 0))
                {
                    steps[steps.IndexOf(weakest)] = step;
                }
            }
            else if (steps.Count < AlertLedger.MaxSteps)
            {
                steps.Add(step);
            }
        }

        var higher = next.Level >= current.Level ? next : current;
        var level = higher.Level;
        var newest = repeated ? next : current;
        return current with
        {
            FirstUtc = current.FirstUtc < next.FirstUtc ? current.FirstUtc : next.FirstUtc,
            LastUtc = newest.LastUtc,
            Level = level,
            Confidence = higher.Confidence,
            Score = Math.Max(current.Score, ProgramComparison.Score(steps)),
            Title = higher.Title,
            Process = newest.Process,
            Program = newest.Program,
            Reason = level == RiskLevel.Information ? next.Reason : Reasons(current.Reason, next),
            Steps = [.. steps.OrderBy(step => step.TimeUtc).ThenBy(step => step.Indicator ?? 0)],
            Caveats = [.. higher.Caveats.Union((higher == next ? current : next).Caveats.Where(AlertBuilder.GapCaveat.Equals))],
            Occurrences = current.Occurrences + (repeated ? 1 : 0),
        };
    }

    // Je Art des Satzes gilt der neueste; Früheres bleibt stehen. Ein Vergleich ersetzt „nicht möglich“.
    private static LocalText Reasons(LocalText current, Alert next)
    {
        var parts = current.Parts().ToList();
        if (next.Level > RiskLevel.Information)
        {
            foreach (var part in next.Reason.Parts())
            {
                var index = parts.FindIndex(known => known.Value == part.Value || (Destinations(known) > 0 && Destinations(part) > 0));
                // Die Anzahl der Ziele sinkt nicht, wenn frühere das Fenster verlassen.
                if (index >= 0 && Destinations(part) < Destinations(parts[index]))
                {
                    continue;
                }

                if (index >= 0)
                {
                    parts[index] = part;
                }
                else
                {
                    parts.Add(part);
                }
            }
        }

        if (parts.Any(part => part.Value == "reason.program.compared"))
        {
            parts.RemoveAll(part => part.Value == "reason.program.noComparison");
            // Der Schlusssatz steht hinten.
            var closing = parts.First(part => part.Value == "reason.program.compared");
            parts.Remove(closing);
            parts.Add(closing);
        }

        return LocalText.Sentences(parts);
    }

    // Wie viele Ziele ein Satz nennt; 0 bei anderen Sätzen.
    private static long Destinations(LocalText part) => part.Value switch
    {
        OneDestination => 1,
        ManyDestinations when part.Items is [var count, ..] => count.NumberValue,
        _ => 0,
    };

    private Alert Emit(State state, DateTime nowUtc)
    {
        _pending.Remove(state);
        state.ReportedAtUtc = nowUtc;
        return state.Current;
    }

    private sealed class State(Alert current)
    {
        public Alert Current { get; set; } = current;

        public DateTime ReportedAtUtc { get; set; }
    }
}
