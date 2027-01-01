# OpenSentinel.Notifications

Decides which alerts are reported (`AlertNotificationPolicy`), without its own display.

- Unacknowledged alerts from the user interface's notification level upward (default Medium): notice in the notification area; from High upward also a popup. Below the notification level, alerts are only remembered. Changing the level does not report anything retroactively.
- Each alert is reported once. It is reported again only when its level has risen or an acknowledged alert is open again.
- For the first state after startup, only alerts from High upward are reported, provided the notification level allows it.

The display (tray and popup) is in `OpenSentinel.UI`.
