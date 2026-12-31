using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Collections;
using OpenSentinel.ETW;

namespace OpenSentinel.RegistryMonitoring;

/// <summary>Ein Registry-Zugriff mit vollem Pfad. Wertinhalte liefert die Quelle nicht.</summary>
public sealed record RegistryAccessRecord(
    int ProcessId, DateTime TimeUtc, string Path, string ValueName, RegistryCounters Counters);

/// <summary>
/// Löst die Schlüsselblöcke (KCB) zu Pfaden auf. Ist der Basisschlüssel unbekannt, beginnt der Pfad mit
/// <c>?</c>. Ohne Uhrzugriff und nicht threadsicher.
/// </summary>
public sealed class RegistryActivityCorrelator(Action<RegistryAccessRecord> emit, int maxKeys = 200_000)
{
    private const string UnknownKey = "?";
    private const uint Reparse = 0x104;
    private const uint BufferOverflow = 0x80000005;
    private const uint BufferTooSmall = 0xC0000023;
    private const uint AccessDenied = 0xC0000022;
    private const uint NameNotFound = 0xC0000034;

    private readonly BoundedMap<ulong, string> _keys = new(maxKeys);

    /// <summary>Anzahl der wegen voller Tabelle verdrängten Einträge.</summary>
    public long Evicted { get; private set; }

    /// <summary>Eintrag aus dem Bestand. Neuere Angaben aus der Sitzung haben Vorrang.</summary>
    public void AddInventory(ulong kcb, string name)
    {
        if (!_keys.TryGetValue(kcb, out _))
        {
            SetKey(kcb, name);
        }
    }

    public void Handle(RegistryEvent registryEvent)
    {
        ArgumentNullException.ThrowIfNull(registryEvent);
        switch (registryEvent.Operation)
        {
            case RegistryOperation.KeyNamed:
                SetKey(registryEvent.Kcb, registryEvent.Name);
                return;
            case RegistryOperation.KeyForgotten:
                _keys.Remove(registryEvent.Kcb, out _);
                return;
        }

        var (path, value) = registryEvent.Operation switch
        {
            RegistryOperation.Open or RegistryOperation.Create => (Combine(registryEvent.Kcb, registryEvent.Name), ""),
            RegistryOperation.Delete => (Key(registryEvent.Kcb), ""),
            _ => (Key(registryEvent.Kcb), registryEvent.Name),
        };

        emit(new RegistryAccessRecord(
            registryEvent.ProcessId,
            registryEvent.TimestampUtc,
            Display(path),
            value,
            Count(registryEvent.Operation, registryEvent.Status)));
    }

    /// <summary>Kurzform: <c>HKLM\…</c> und <c>HKU\SID\…</c>.</summary>
    public static string Display(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return Shorten(path, @"\REGISTRY\MACHINE", "HKLM") ?? Shorten(path, @"\REGISTRY\USER", "HKU") ?? path;

        static string? Shorten(string path, string prefix, string name) =>
            path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && (path.Length == prefix.Length || path[prefix.Length] == '\\')
                ? string.Concat(name, path.AsSpan(prefix.Length))
                : null;
    }

    private static RegistryCounters Count(RegistryOperation operation, uint status)
    {
        // Eine Größenabfrage mit zu kleinem Puffer ist ein Lesen und kein Fehler.
        var success = (status < 0x80000000 && status != Reparse)
            || (operation == RegistryOperation.ReadValue && status is BufferOverflow or BufferTooSmall);
        if (!success)
        {
            return status switch
            {
                AccessDenied => new RegistryCounters { Denied = 1 },
                NameNotFound => new RegistryCounters { NotFound = 1 },
                Reparse => default,
                _ => new RegistryCounters { Failed = 1 },
            };
        }

        return operation switch
        {
            RegistryOperation.Open => new RegistryCounters { Opens = 1 },
            RegistryOperation.Create => new RegistryCounters { Creates = 1 },
            RegistryOperation.Delete => new RegistryCounters { Deletes = 1 },
            RegistryOperation.SetValue => new RegistryCounters { SetValues = 1 },
            RegistryOperation.DeleteValue => new RegistryCounters { DeleteValues = 1 },
            _ => new RegistryCounters { ReadValues = 1 },
        };
    }

    private void SetKey(ulong kcb, string name)
    {
        if (_keys.Set(kcb, name, out _))
        {
            Evicted++;
        }
    }

    private string Key(ulong kcb) => _keys.TryGetValue(kcb, out var name) ? name : UnknownKey;

    // Bei KCB 0 ist der Name schon der volle Pfad.
    private string Combine(ulong kcb, string name)
    {
        if (kcb == 0)
        {
            return name;
        }

        return name.Length == 0 ? Key(kcb) : $@"{Key(kcb)}\{name}";
    }
}
