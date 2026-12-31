using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>
/// Sitzung für WMI-Abfragen. Nur lokale Operationen werden weitergereicht.
/// <paramref name="handle"/> läuft im Verarbeitungsthread der Sitzung.
/// </summary>
public sealed class WmiTraceSession(TraceSessionNames names, Action<WmiOperation> handle) : TraceSessionBase
{
    private const int OperationEventId = 11;
    private static readonly Guid WmiActivityProvider = new("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa");

    public override void Start()
    {
        try
        {
            var session = Own(new TraceEventSession(names.WmiSession));
            session.EnableProvider(
                WmiActivityProvider,
                TraceEventLevel.Informational,
                ulong.MaxValue,
                new TraceEventProviderOptions { EventIDsToEnable = [OperationEventId] });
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
        if (data.ProviderGuid != WmiActivityProvider || (int)data.ID != OperationEventId)
        {
            return;
        }

        try
        {
            if (!WmiActivityEventReader.TryRead(data.EventData(), data.Version, data.TimeStamp.ToUniversalTime(), out var operation))
            {
                CountReadError();
            }
            else if (operation.IsLocal)
            {
                handle(operation);
            }
        }
        // Eine Ausnahme im Rückruf würde die Verarbeitung der Sitzung abbrechen; sie wird stattdessen gezählt.
        catch (Exception)
        {
            CountReadError();
        }
    }
}
