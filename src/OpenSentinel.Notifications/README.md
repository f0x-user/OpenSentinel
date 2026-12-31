# OpenSentinel.Notifications

Entscheidet, welche Warnungen gemeldet werden (`AlertNotificationPolicy`), ohne eigene Anzeige.

- Unbestätigte Warnungen ab Mittel: Hinweis im Infobereich; ab Hoch zusätzlich ein Popup.
- Jede Warnung einmal, erneut nur bei gestiegener Stufe.
- Beim ersten Stand nach dem Start wird nur ab Hoch gemeldet.

Die Anzeige (Tray und Popup) liegt in `OpenSentinel.UI`.
