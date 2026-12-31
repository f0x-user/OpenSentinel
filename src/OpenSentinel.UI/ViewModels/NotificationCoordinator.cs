using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.Notifications;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Ein Hinweis im Infobereich. Ohne <see cref="AlertId"/> führt er zur Liste der Warnungen.</summary>
public sealed record TrayHint(string Title, string Text, Guid? AlertId, bool IsSevere);

/// <summary>Verteilt neue Warnungen auf Hinweis und Popup.</summary>
public sealed class NotificationCoordinator(PopupViewModel popup, Func<bool> notifyMedium)
{
    private readonly AlertNotificationPolicy _policy = new();

    public event Action<TrayHint>? HintRequested;

    public async Task UpdateAsync(IReadOnlyList<AlertSummary> alerts)
    {
        var due = _policy.Update(alerts);
        var withMedium = notifyMedium();

        // Ab Hoch wird immer gemeldet.
        if (Compose([.. due.Where(entry => entry.ShowPopup || withMedium)]) is { } hint)
        {
            HintRequested?.Invoke(hint);
        }

        await popup.UpdateAsync(alerts);
        var popups = due.Where(entry => entry.ShowPopup).Select(entry => entry.Alert).ToList();
        if (popups.Count > 0)
        {
            await popup.AddAsync(popups);
        }
    }

    // Die Längen sind die Grenzen der Windows-Benachrichtigung im Infobereich.
    internal static TrayHint? Compose(IReadOnlyList<AlertNotification> due)
    {
        if (due.Count == 0)
        {
            return null;
        }

        var worst = due.OrderByDescending(entry => entry.Alert.Level).ThenByDescending(entry => entry.Alert.LastUtc).First().Alert;
        var severe = worst.Level >= Core.Alerts.RiskLevel.High;
        var text = $"{Format.Program(worst.Program)}: {Format.Text(worst.Reason)}";
        return due.Count == 1
            ? new TrayHint(Shorten($"{DisplayText.Level(worst.Level)}: {Format.Text(worst.Title)}", 63), Shorten(text, 255), worst.Id, severe)
            : new TrayHint(
                Shorten($"{due.Count} neue Warnungen, höchste Stufe {DisplayText.Level(worst.Level)}", 63),
                Shorten(text, 255), null, severe);
    }

    private static string Shorten(string text, int length)
    {
        if (text.Length <= length)
        {
            return text;
        }

        // Kein Surrogatpaar zerschneiden.
        var end = char.IsHighSurrogate(text[length - 2]) ? length - 2 : length - 1;
        return text[..end] + "…";
    }
}
