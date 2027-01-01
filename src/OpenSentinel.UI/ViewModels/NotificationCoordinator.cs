using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.Notifications;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Ein Hinweis im Infobereich. Ohne <see cref="AlertId"/> führt er zur Liste der Warnungen.</summary>
public sealed record TrayHint(string Title, string Text, Guid? AlertId, bool IsSevere);

/// <summary>Verteilt neue Warnungen auf Hinweis und Popup.</summary>
public sealed class NotificationCoordinator(PopupViewModel popup, Func<RiskLevel> minimumLevel)
{
    private readonly AlertNotificationPolicy _policy = new();

    public event Action<TrayHint>? HintRequested;

    public async Task UpdateAsync(IReadOnlyList<AlertSummary> alerts)
    {
        var due = _policy.Update(alerts, minimumLevel());
        if (Compose(due, popup.Text) is { } hint)
        {
            HintRequested?.Invoke(hint);
        }

        await popup.UpdateAsync(alerts);
        // Während des Wartens kann die Meldestufe strenger geworden sein.
        var popups = due.Where(entry => entry.ShowPopup && entry.Alert.Level >= minimumLevel()).Select(entry => entry.Alert).ToList();
        if (popups.Count > 0)
        {
            await popup.AddAsync(popups);
        }
    }

    /// <summary>Die Meldestufe wurde geändert: Was sie nicht mehr meldet, verschwindet aus dem Popup.</summary>
    public void ApplyMinimumLevel() => popup.RemoveBelow(minimumLevel());

    // Die Längen sind die Grenzen der Windows-Benachrichtigung im Infobereich.
    internal static TrayHint? Compose(IReadOnlyList<AlertNotification> due, Localizer text)
    {
        if (due.Count == 0)
        {
            return null;
        }

        var worst = due.OrderByDescending(entry => entry.Alert.Level).ThenByDescending(entry => entry.Alert.LastUtc).First().Alert;
        var severe = worst.Level >= RiskLevel.High;
        var body = $"{Format.Program(worst.Program, text)}: {text.Render(worst.Reason)}";
        var level = DisplayText.Level(worst.Level, text.Culture);
        return due.Count == 1
            ? new TrayHint(Shorten(text.Format("Tray.HintOne", level, text.Render(worst.Title)), 63), Shorten(body, 255), worst.Id, severe)
            : new TrayHint(
                Shorten(text.Format("Tray.HintMany", due.Count, level), 63),
                Shorten(body, 255), null, severe);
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
