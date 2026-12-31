using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Connection;

namespace OpenSentinel.UI.ViewModels;

/// <summary>Eine Warnung im Popup.</summary>
public sealed partial class PopupItem(AlertSummary summary, TimeProvider time) : ObservableObject
{
    public const string UnknownTarget = "nicht bekannt";

    [ObservableProperty]
    public partial string Target { get; set; } = UnknownTarget;

    internal bool TargetLoaded { get; set; }

    public AlertItem Alert { get; private set; } = new(summary, time);

    internal void Update(AlertSummary summary)
    {
        if (summary != Alert.Summary)
        {
            // Mit neuen Merkmalen kann sich auch das Ziel geändert haben.
            TargetLoaded = false;
            Alert = new AlertItem(summary, time);
            OnPropertyChanged(nameof(Alert));
            OnPropertyChanged(nameof(Reason));
        }
    }

    public string Reason => Format.Text(Alert.Summary.Reason);
}

/// <summary>
/// Das eine Popup für alle schweren Warnungen: schwerste zuerst, höchstens <see cref="Capacity"/> zum Blättern.
/// Verschwindet nur durch den Benutzer oder wenn die Warnung bestätigt ist.
/// </summary>
public sealed partial class PopupViewModel(ISentinelClient client, TimeProvider time) : ObservableObject
{
    public const int Capacity = 20;

    private readonly List<PopupItem> _items = [];
    private readonly HashSet<Guid> _overflow = [];
    private int _index;

    public PopupItem? Current => _items.Count > 0 ? _items[_index] : null;

    public bool HasItems => _items.Count > 0;

    public int Count => _items.Count;

    public string Position => $"Warnung {_index + 1} von {_items.Count}";

    public string Overflow => _overflow.Count > 0 ? $"Weitere Warnungen: {_overflow.Count}" : "";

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
                _items.Add(new PopupItem(alert, time));
            }
        }

        var sorted = _items
            .OrderByDescending(item => item.Alert.Level)
            .ThenByDescending(item => item.Alert.Summary.LastUtc)
            .ToList();
        foreach (var dropped in sorted.Skip(Capacity))
        {
            _overflow.Add(dropped.Alert.Summary.Id);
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
        _overflow.RemoveWhere(id => byId.TryGetValue(id, out var alert) && alert.AcknowledgedUtc is not null);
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
                item.Target = target is null ? PopupItem.UnknownTarget : DisplayText.Clean(target);
            }
            catch (Exception exception) when (ErrorText.IsExpected(exception))
            {
                // Das Popup steht auch ohne Ziel; beim nächsten Stand wird neu versucht.
                item.TargetLoaded = false;
            }
        }
    }
}
