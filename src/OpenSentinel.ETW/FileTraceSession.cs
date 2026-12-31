using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>Sitzung der Dateiüberwachung. <paramref name="handle"/> läuft im Verarbeitungsthread der Sitzung.</summary>
public sealed class FileTraceSession(TraceSessionNames names, Action<FileEvent> handle) : TraceSessionBase
{
    private const ulong Keywords = 0xFF0;
    private static readonly Guid KernelFileProvider = new("edd08927-9cc4-4e65-b970-c2560fb5c289");

    // Ereignis 30 (CreateNewFile) fehlt absichtlich: Es folgt bei neuen Dateien auf 12 und dessen Ergebnis und
    // hat selbst keines. Als Öffnen gelesen, verwirft es den Stand der gerade geöffneten Datei.
    private static readonly int[] EventIds = [10, 11, 12, 13, 14, 15, 16, 17, 24, 26, 27, 28];

    public override void Start()
    {
        try
        {
            var session = Own(new TraceEventSession(names.FileSession));
            session.BufferSizeMB = 256;
            session.EnableProvider(
                KernelFileProvider, TraceEventLevel.Informational, Keywords, new TraceEventProviderOptions { EventIDsToEnable = EventIds });
            session.Source.AllEvents += OnEvent;
            Listen(session);
        }
        catch
        {
            Stop();
            throw;
        }
    }

    private void OnEvent(TraceEvent data)
    {
        if (data.ProviderGuid != KernelFileProvider || Array.IndexOf(EventIds, (int)data.ID) < 0)
        {
            return;
        }

        try
        {
            if (KernelFileEventReader.TryRead(
                (int)data.ID, data.Version, data.EventData(), data.TimeStamp.ToUniversalTime(), data.ProcessID, out var result))
            {
                handle(result);
            }
            else
            {
                CountReadError();
            }
        }
        // Eine Ausnahme im Rückruf würde die Verarbeitung der Sitzung abbrechen; sie wird stattdessen gezählt.
        catch (Exception)
        {
            CountReadError();
        }
    }
}
