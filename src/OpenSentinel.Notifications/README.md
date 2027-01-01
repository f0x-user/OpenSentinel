# OpenSentinel.Notifications

Entscheidet, welche Warnungen gemeldet werden (`AlertNotificationPolicy`), ohne eigene Anzeige.

- Unbestätigte Warnungen ab der Meldestufe der Oberfläche (Standard Mittel): Hinweis im Infobereich; ab Hoch zusätzlich
  ein Popup. Unter der Meldestufe wird nur gemerkt; ein Ändern der Stufe meldet nichts nachträglich.
- Jede Warnung einmal, erneut nur bei gestiegener Stufe oder wenn eine bestätigte wieder offen ist.
- Beim ersten Stand nach dem Start wird nur ab Hoch gemeldet, sofern die Meldestufe das zulässt.

Die Anzeige (Tray und Popup) liegt in `OpenSentinel.UI`.
