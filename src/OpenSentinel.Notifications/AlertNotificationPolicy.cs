using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;

namespace OpenSentinel.Notifications;

/// <param name="ShowPopup">Zusätzlich zum Hinweis im Infobereich ein eigenes Fenster.</param>
public sealed record AlertNotification(AlertSummary Alert, bool ShowPopup);

/// <summary>
/// Entscheidet, welche Warnungen gemeldet werden: unbestätigte ab Mittel, jede einmal und erneut nur, wenn ihre
/// Stufe steigt. Nicht threadsicher.
/// </summary>
public sealed class AlertNotificationPolicy
{
    private readonly Dictionary<Guid, RiskLevel> _seen = [];
    private bool _started;

    /// <param name="alerts">Der aktuelle Stand aller Warnungen.</param>
    public IReadOnlyList<AlertNotification> Update(IReadOnlyList<AlertSummary> alerts)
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
            var known = _seen.TryGetValue(alert.Id, out var level);
            // Auch ein Rückgang wird gemerkt, damit ein späterer Wiederanstieg erneut gemeldet wird.
            _seen[alert.Id] = alert.Level;
            if (alert.Level < RiskLevel.Medium || (known && alert.Level <= level))
            {
                continue;
            }

            // Beim ersten Stand wird Mittel nur gemerkt. Ab Hoch wird gemeldet, denn die Warnung kann entstanden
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
