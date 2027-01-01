using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;

namespace OpenSentinel.FileSystem;

/// <summary>
/// Führt die Dateiereignisse zu Datensätzen zusammen: FileObject zu Pfad und Summen, Irp zu offener
/// Operation, FileKey zu Pfad als Ersatz. Ohne Uhrzugriff und nicht threadsicher.
/// </summary>
public sealed class FileActivityCorrelator(
    Action<FileAccessRecord> emit,
    int maxOperations = 100_000,
    int maxObjects = 200_000,
    int maxNames = 300_000)
{
    public static readonly TimeSpan MaxHold = TimeSpan.FromSeconds(10);

    private const int SystemProcessId = 4;
    private const uint DeleteOnClose = 0x1000;
    private const uint PagingIo = 0x2;
    private const uint BasicInformation = 4;
    private const uint Reparse = 0x104;
    private const uint AccessDenied = 0xC0000022;
    private const uint NameNotFound = 0xC0000034;
    private const uint PathNotFound = 0xC000003A;
    private const uint NoSuchFile = 0xC000000F;

    private readonly BoundedMap<ulong, FileEvent> _operations = new(maxOperations);
    private readonly BoundedMap<ulong, FileState> _objects = new(maxObjects);
    private readonly BoundedMap<ulong, string> _names = new(maxNames);
    private readonly Dictionary<int, FileState> _notFound = [];
    private readonly Queue<(FileState State, Segment Segment)> _due = new();

    /// <summary>Anzahl der wegen voller Tabellen verdrängten Einträge.</summary>
    public long Evicted { get; private set; }

    /// <summary>Eintrag aus dem Bestand. Neuere Angaben aus der Sitzung haben Vorrang.</summary>
    public void AddInventory(ulong fileKey, string name)
    {
        if (!_names.TryGetValue(fileKey, out _))
        {
            SetName(fileKey, name);
        }
    }

    public void Handle(FileEvent fileEvent)
    {
        ArgumentNullException.ThrowIfNull(fileEvent);
        Tick(fileEvent.TimestampUtc);
        switch (fileEvent)
        {
            case FileNamed { IsRemoved: true } removed:
                _names.Remove(removed.FileKey, out _);
                break;
            case FileNamed named:
                SetName(named.FileKey, named.Name);
                break;
            case FileCreateRequested create:
                // Die Adresse wird neu vergeben, ein alter Stand dazu ist damit abgeschlossen.
                if (_objects.Remove(create.FileObject, out var previous))
                {
                    Emit(previous);
                }

                Pend(create.Irp, create);
                break;
            case FileCleanedUp cleanedUp:
                if (_objects.TryGetValue(cleanedUp.FileObject, out var open))
                {
                    CountDeleteOnClose(open, cleanedUp);
                }

                break;
            case FileClosed closed:
                Close(closed);
                break;
            case FileTransferRequested transfer:
                // Paging-Vorgänge des Caches würden dieselben Daten ein zweites Mal zählen.
                if ((transfer.IoFlags & PagingIo) == 0)
                {
                    Pend(transfer.Irp, transfer);
                }

                break;
            case FileInformationRequested information:
                // Andere Klassen nicht vormerken, sonst überdecken sie das Umbenennen mit gleichem Irp.
                if (information.InfoClass == BasicInformation)
                {
                    Pend(information.Irp, information);
                }

                break;
            case FilePathRequested path:
                Pend(path.Irp, path);
                break;
            case FileOperationEnded end:
                Complete(end);
                break;
        }
    }

    /// <summary>Gibt Datensätze mit Änderungen aus, die älter als <see cref="MaxHold"/> sind.</summary>
    public void Tick(DateTime nowUtc)
    {
        while (_due.TryPeek(out var next) && (next.State.Segment != next.Segment || (nowUtc - next.Segment.FirstUtc).Duration() >= MaxHold))
        {
            _due.Dequeue();
            if (next.State.Segment == next.Segment)
            {
                Emit(next.State);
            }
        }
    }

    /// <summary>Gibt alle noch zurückgehaltenen Datensätze aus.</summary>
    public void Flush()
    {
        while (_due.TryDequeue(out var next))
        {
            if (next.State.Segment == next.Segment)
            {
                Emit(next.State);
            }
        }
    }

    private void SetName(ulong fileKey, string name)
    {
        if (_names.Set(fileKey, name, out _))
        {
            Evicted++;
        }
    }

    private void Pend(ulong irp, FileEvent operation)
    {
        if (_operations.Set(irp, operation, out _))
        {
            Evicted++;
        }
    }

    private void Close(FileClosed closed)
    {
        if (!_objects.Remove(closed.FileObject, out var state))
        {
            return;
        }

        CountDeleteOnClose(state, closed);
        Emit(state);
    }

    // Dafür kommt kein Löschereignis; veranlasst hat es, wer die Datei so geöffnet hat. Windows löscht beim
    // Schließen des letzten Handles. Die Freigabe des Objekts zählt nur, falls dieses Ereignis fehlt.
    private void CountDeleteOnClose(FileState state, FileEvent closing)
    {
        if (!state.DeleteOnClose)
        {
            return;
        }

        state.DeleteOnClose = false;
        var opener = state.OpenerId ?? closing.ProcessId;
        Add(state, (opener, AttributionQuality.Exact), closing.TimestampUtc, new FileCounters { Deletes = 1 });
    }

    private void Complete(FileOperationEnded end)
    {
        if (!_operations.Remove(end.Irp, out var operation))
        {
            return;
        }

        var success = end.Status < 0x80000000 && end.Status != Reparse;
        switch (operation)
        {
            case FileCreateRequested create:
                Created(create, end, success);
                break;
            case FileTransferRequested transfer:
                if (success)
                {
                    var bytes = (long)end.Information;
                    var counters = transfer.IsWrite
                        ? new FileCounters { Writes = 1, BytesWritten = bytes }
                        : new FileCounters { Reads = 1, BytesRead = bytes };
                    Add(State(transfer.FileObject, transfer.FileKey), transfer, counters);
                }
                // Sonst zählt nichts: Abgelehntes Fast I/O wird wiederholt, Dateiende ist kein Fehler.
                else if (end.Status == AccessDenied)
                {
                    Add(State(transfer.FileObject, transfer.FileKey), transfer, new FileCounters { Denied = 1 });
                }

                break;
            case FileInformationRequested information:
                Add(
                    State(information.FileObject, information.FileKey),
                    information,
                    success ? new FileCounters { AttributeChanges = 1 } : Failure(end.Status));
                break;
            case FilePathRequested path:
                PathOperation(path, end.Status, success);
                break;
        }
    }

    private void Created(FileCreateRequested create, FileOperationEnded end, bool success)
    {
        if (success)
        {
            var state = new FileState(create.Name)
            {
                OpenerId = create.ProcessId,
                DeleteOnClose = (create.CreateOptions & DeleteOnClose) != 0,
            };
            Store(create.FileObject, state);
            Add(state, (create.ProcessId, AttributionQuality.Exact), create.TimestampUtc, new FileCounters
            {
                Opens = 1,
                Creates = end.Information == 2 ? 1 : 0,
                Overwrites = end.Information is 0 or 3 ? 1 : 0,
            });
        }
        else if (end.Status is NameNotFound or PathNotFound or NoSuchFile)
        {
            // Suchläufe erzeugen massenhaft solche Fehlschläge: nur je Prozess zählen.
            if (!_notFound.TryGetValue(create.ProcessId, out var misses))
            {
                _notFound[create.ProcessId] = misses = new FileState("") { IsNotFound = true };
            }

            Add(misses, (create.ProcessId, AttributionQuality.Exact), create.TimestampUtc, new FileCounters { NotFound = 1 });
        }
        else if (end.Status != Reparse)
        {
            var failed = new FileState(create.Name);
            Add(failed, (create.ProcessId, AttributionQuality.Exact), create.TimestampUtc, Failure(end.Status));
            Emit(failed);
        }
    }

    private void PathOperation(FilePathRequested request, uint status, bool success)
    {
        var state = State(request.FileObject, request.FileKey);
        var actor = Actor(state, request.ProcessId);
        var time = request.TimestampUtc;
        switch (request.Operation)
        {
            case FilePathOperation.Delete:
                if (!string.Equals(state.Path, request.FilePath, StringComparison.OrdinalIgnoreCase))
                {
                    Emit(state);
                    state.Path = request.FilePath;
                }

                Add(state, actor, time, success ? new FileCounters { Deletes = 1 } : Failure(status));
                break;
            case FilePathOperation.Rename:
                if (!success)
                {
                    Add(state, actor, time, Failure(status));
                    break;
                }

                Emit(state);
                Add(state, actor, time, new FileCounters { Renames = 1 });
                Emit(state, request.FilePath);
                state.Path = request.FilePath;
                if (request.FileKey != 0)
                {
                    SetName(request.FileKey, request.FilePath);
                }

                break;
            case FilePathOperation.Link:
                // Ein harter Verweis ist ein neuer Name: als Erstellen dieses Namens führen.
                var link = new FileState(request.FilePath);
                Add(link, actor, time, success ? new FileCounters { Creates = 1 } : Failure(status));
                Emit(link);
                break;
        }
    }

    private static FileCounters Failure(uint status) =>
        status == AccessDenied ? new FileCounters { Denied = 1 } : new FileCounters { Failed = 1 };

    // Ein unbekanntes Objekt war schon vor dem Start offen oder sein Öffnen ging verloren.
    private FileState State(ulong fileObject, ulong fileKey)
    {
        if (_objects.TryGetValue(fileObject, out var state))
        {
            return state;
        }

        state = new FileState(_names.TryGetValue(fileKey, out var name) ? name : "") { FileKey = fileKey };
        Store(fileObject, state);
        return state;
    }

    private void Store(ulong fileObject, FileState state)
    {
        if (_objects.Set(fileObject, state, out var evicted))
        {
            Evicted++;
            Emit(evicted);
        }
    }

    // Kopieren und Schließen laufen teils unter „System“; dann handelt, wer die Datei geöffnet hat.
    private static (int ProcessId, AttributionQuality Quality) Actor(FileState state, int headerProcessId)
    {
        if (headerProcessId != SystemProcessId)
        {
            return (headerProcessId, AttributionQuality.Exact);
        }

        return state.OpenerId switch
        {
            null => (SystemProcessId, AttributionQuality.Unknown),
            SystemProcessId => (SystemProcessId, AttributionQuality.Exact),
            { } opener => (opener, AttributionQuality.Inferred),
        };
    }

    private void Add(FileState state, FileEvent operation, FileCounters counters) =>
        Add(state, Actor(state, operation.ProcessId), operation.TimestampUtc, counters);

    private void Add(FileState state, (int ProcessId, AttributionQuality Quality) actor, DateTime time, FileCounters counters)
    {
        if (state.Segment is { } current && (current.ProcessId != actor.ProcessId || current.Attribution != actor.Quality))
        {
            Emit(state);
        }

        if (state.Segment is null)
        {
            state.Segment = new Segment(actor.ProcessId, actor.Quality, time);
            _due.Enqueue((state, state.Segment));
        }

        state.Segment.Counters += counters;
        if (time > state.Segment.LastUtc)
        {
            state.Segment.LastUtc = time;
        }
    }

    private void Emit(FileState state, string newPath = "")
    {
        if (state.Segment is not { } segment)
        {
            return;
        }

        state.Segment = null;
        // Beim ersten Zugriff war der Bestand vielleicht noch nicht geladen.
        if (state.Path.Length == 0 && _names.TryGetValue(state.FileKey, out var name))
        {
            state.Path = name;
        }

        if (state.IsNotFound)
        {
            _notFound.Remove(segment.ProcessId);
        }

        emit(new FileAccessRecord(
            segment.ProcessId, segment.FirstUtc, segment.LastUtc, state.Path, newPath, segment.Counters, segment.Attribution));
    }

    private sealed class FileState(string path)
    {
        public string Path { get; set; } = path;

        /// <summary>Nur bei Objekten, deren Öffnen nicht gesehen wurde.</summary>
        public ulong FileKey { get; init; }

        public int? OpenerId { get; init; }

        public bool DeleteOnClose { get; set; }

        public bool IsNotFound { get; init; }

        /// <summary>Noch nicht ausgegebene Zugriffe.</summary>
        public Segment? Segment { get; set; }
    }

    private sealed class Segment(int processId, AttributionQuality attribution, DateTime firstUtc)
    {
        public int ProcessId { get; } = processId;

        public AttributionQuality Attribution { get; } = attribution;

        public DateTime FirstUtc { get; } = firstUtc;

        public DateTime LastUtc { get; set; } = firstUtc;

        public FileCounters Counters { get; set; }
    }
}
