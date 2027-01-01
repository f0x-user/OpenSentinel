using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Localization;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Eine Warnung im Popup.</summary>
public sealed partial class PopupItem(AlertSummary summary, TimeProvider time, Localizer text) : ObservableObject
{
    private string? _target;

    internal bool TargetLoaded { get; set; }

    public AlertItem Alert { get; private set; } = new(summary, time, text);

    /// <summary>Das betroffene Ziel oder „nicht bekannt“.</summary>
    public string Target => _target is null ? text["Common.NotKnown"] : DisplayText.Clean(_target);

    public string Reason => Alert.Reason;

    internal void SetTarget(string? target)
    {
        _target = target;
        OnPropertyChanged(nameof(Target));
    }

    internal void Update(AlertSummary summary)
    {
        if (summary != Alert.Summary)
        {
            // Mit neuen Merkmalen kann sich auch das Ziel geändert haben.
            TargetLoaded = false;
            Alert = new AlertItem(summary, time, text);
            OnPropertyChanged(nameof(Alert));
            OnPropertyChanged(nameof(Reason));
        }
    }

    internal void Relocalize()
    {
        Alert = new AlertItem(Alert.Summary, time, text);
        OnPropertyChanged(string.Empty);
    }
}

/// <summary>
/// Das eine Popup für alle schweren Warnungen: schwerste zuerst, höchstens <see cref="Capacity"/> zum Blättern.
/// Verschwindet nur durch den Benutzer oder wenn die Warnung bestätigt ist.
/// </summary>
public sealed partial class PopupViewModel : ObservableObject
{
    private readonly ISentinelClient client;
    private readonly TimeProvider time;
    public const int Capacity = 20;

    private readonly List<PopupItem> _items = [];
    private readonly Dictionary<Guid, RiskLevel> _overflow = [];
    private int _index;

    public PopupViewModel(ISentinelClient client, TimeProvider time, Localizer? text = null)
    {
        this.client = client;
        this.time = time;
        Text = text ?? new Localizer();
        Text.Changed += () =>
        {
            _items.ForEach(item => item.Relocalize());
            Changed();
        };
    }

    internal Localizer Text { get; }

    public PopupItem? Current => _items.Count > 0 ? _items[_index] : null;

    public bool HasItems => _items.Count > 0;

    public int Count => _items.Count;

    public string Position => Text.Format("Popup.Position", _index + 1, _items.Count);

    public string Overflow => _overflow.Count > 0 ? Text.Format("Popup.Overflow", _overflow.Count) : "";

    public event Action<Guid>? DetailsRequested;

    public async Task AddAsync(IEnumerable<AlertSummary> alerts)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        var current = Current;
        foreach (var alert in alerts)
        {
            if (_items.FirstOrDefault(item => item.Alert.Summary.Id == alert.Id) is { } known)
            {
                known.Update(alert);
            }
            else
            {
                _overflow.Remove(alert.Id);
                _items.Add(new PopupItem(alert, time, Text));
            }
        }

        var sorted = _items
            .OrderByDescending(item => item.Alert.Level)
            .ThenByDescending(item => item.Alert.Summary.LastUtc)
            .ToList();
        foreach (var dropped in sorted.Skip(Capacity))
        {
            _overflow[dropped.Alert.Summary.Id] = dropped.Alert.Level;
        }

        _items.Clear();
        _items.AddRange(sorted.Take(Capacity));

        // Die gerade gezeigte Warnung bleibt stehen, damit kein Klick eine andere trifft.
        _index = current is null ? 0 : Math.Max(0, _items.IndexOf(current));
        Changed();
        await LoadTargetsAsync();
    }

    /// <summary>Übernimmt den neuen Stand und nimmt bestätigte Warnungen heraus.</summary>
    public async Task UpdateAsync(IReadOnlyList<AlertSummary> alerts)
    {
        ArgumentNullException.ThrowIfNull(alerts);
        var byId = alerts.ToDictionary(alert => alert.Id);
        var current = Current;
        foreach (var id in _overflow.Keys.ToList())
        {
            if (byId.TryGetValue(id, out var alert))
            {
                if (alert.AcknowledgedUtc is null)
                {
                    _overflow[id] = alert.Level;
                }
                else
                {
                    _overflow.Remove(id);
                }
            }
        }

        _items.RemoveAll(item => byId.TryGetValue(item.Alert.Summary.Id, out var alert) && alert.AcknowledgedUtc is not null);
        foreach (var item in _items)
        {
            if (byId.TryGetValue(item.Alert.Summary.Id, out var alert))
            {
                item.Update(alert);
            }
        }

        Keep(current);
        await LoadTargetsAsync();
    }

    /// <summary>Nimmt Warnungen unter der Stufe heraus, ohne sie zu bestätigen; sie kommen nicht von selbst zurück.</summary>
    public void RemoveBelow(RiskLevel minimum)
    {
        var current = Current;
        foreach (var id in _overflow.Where(entry => entry.Value < minimum).Select(entry => entry.Key).ToList())
        {
            _overflow.Remove(id);
        }

        _items.RemoveAll(item => item.Alert.Level < minimum);
        Keep(current);
    }

    /// <summary>Schließt das Popup; die Warnungen bleiben offen.</summary>
    [RelayCommand]
    public void Later()
    {
        _items.Clear();
        _overflow.Clear();
        _index = 0;
        Changed();
    }

    [RelayCommand]
    private void OpenDetails()
    {
        if (Current is not { } current)
        {
            return;
        }

        var id = current.Alert.Summary.Id;
        _items.Remove(current);
        Keep(null);
        DetailsRequested?.Invoke(id);
    }

    private bool CanPrevious() => _index > 0;

    private bool CanNext() => _index < _items.Count - 1;

    [RelayCommand(CanExecute = nameof(CanPrevious))]
    private void Previous()
    {
        _index--;
        Changed();
    }

    [RelayCommand(CanExecute = nameof(CanNext))]
    private void Next()
    {
        _index++;
        Changed();
    }

    private void Keep(PopupItem? current)
    {
        var found = current is null ? -1 : _items.IndexOf(current);
        _index = found >= 0 ? found : Math.Clamp(_index, 0, Math.Max(0, _items.Count - 1));
        Changed();
    }

    private void Changed()
    {
        OnPropertyChanged(string.Empty);
        PreviousCommand.NotifyCanExecuteChanged();
        NextCommand.NotifyCanExecuteChanged();
    }

    private async Task LoadTargetsAsync()
    {
        foreach (var item in _items.Where(item => !item.TargetLoaded).ToList())
        {
            item.TargetLoaded = true;
            try
            {
                var response = await client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(item.Alert.Summary.Id));
                var steps = response.Alert.Steps;
                var target = steps.LastOrDefault(step => step.Target is not null)?.Target
                    // Fundstellen von Computerdaten sind kein Ziel.
                    ?? steps.Where(step => step.Indicator != IndicatorKind.SystemProfiling)
                        .SelectMany(step => step.Files).FirstOrDefault();
                item.SetTarget(target);
            }
            catch (Exception exception) when (ErrorText.IsExpected(exception))
            {
                // Das Popup steht auch ohne Ziel; beim nächsten Stand wird neu versucht.
                item.TargetLoaded = false;
            }
        }
    }
}
