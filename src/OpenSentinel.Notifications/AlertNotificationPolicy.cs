using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;

namespace OpenSentinel.Notifications;

/// <param name="ShowPopup">Zusätzlich zum Hinweis im Infobereich ein eigenes Fenster.</param>
public sealed record AlertNotification(AlertSummary Alert, bool ShowPopup);

/// <summary>
/// Entscheidet, welche Warnungen gemeldet werden: unbestätigte ab der Mindeststufe, jede einmal und erneut nur, wenn
/// ihre Stufe steigt oder eine bestätigte wieder offen ist. Gemerkt werden alle, damit eine andere Mindeststufe
/// nichts nachträglich meldet. Nicht threadsicher.
/// </summary>
public sealed class AlertNotificationPolicy
{
    private readonly Dictionary<Guid, (RiskLevel Level, bool Acknowledged)> _seen = [];
    private bool _started;

    /// <param name="alerts">Der aktuelle Stand aller Warnungen.</param>
    /// <param name="minimum">Warnungen darunter werden nur gemerkt.</param>
    public IReadOnlyList<AlertNotification> Update(IReadOnlyList<AlertSummary> alerts, RiskLevel minimum)
    {
        ArgumentNullException.ThrowIfNull(alerts);

        // Was der Dienst nicht mehr nennt, muss nicht gemerkt bleiben.
        var listed = alerts.Select(alert => alert.Id).ToHashSet();
        foreach (var gone in _seen.Keys.Where(id => !listed.Contains(id)).ToList())
        {
            _seen.Remove(gone);
        }

        var result = new List<AlertNotification>();
        foreach (var alert in alerts)
        {
            var known = _seen.TryGetValue(alert.Id, out var before);
            // Auch ein Rückgang wird gemerkt, damit ein späterer Wiederanstieg erneut gemeldet wird.
            _seen[alert.Id] = (alert.Level, alert.AcknowledgedUtc is not null);
            if (alert.Level < minimum || (known && alert.Level <= before.Level && !before.Acknowledged))
            {
                continue;
            }

            // Beim ersten Stand wird unter Hoch nur gemerkt. Ab Hoch wird gemeldet, denn die Warnung kann entstanden
            // sein, während die Oberfläche nicht lief.
            if (alert.AcknowledgedUtc is null && (_started || alert.Level >= RiskLevel.High))
            {
                result.Add(new AlertNotification(alert, alert.Level >= RiskLevel.High));
            }
        }

        _started = true;
        return result;
    }

    /// <summary>Anzahl der gemerkten Warnungen.</summary>
    public int Remembered => _seen.Count;
}
