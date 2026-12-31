using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using OpenSentinel.Core.Activity;

namespace OpenSentinel.ETW;

/// <summary>
/// Sitzung für geladene Module. Eigene Sitzung, damit eine Flut keine Prozessereignisse verdrängt.
/// <paramref name="handle"/> läuft im Verarbeitungsthread der Sitzung.
/// </summary>
public sealed class ModuleTraceSession(TraceSessionNames names, Action<ModuleLoad> handle) : TraceSessionBase
{
    // WINEVENT_KEYWORD_IMAGE.
    private const ulong ImageKeyword = 0x40;
    private const int ImageLoadEventId = 5;
    private static readonly Guid KernelProcessProvider = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

    public override void Start()
    {
        try
        {
            var session = Own(new TraceEventSession(names.ModuleSession));
            session.BufferSizeMB = 64;
            session.EnableProvider(
                KernelProcessProvider,
                TraceEventLevel.Informational,
                ImageKeyword,
                new TraceEventProviderOptions { EventIDsToEnable = [ImageLoadEventId] });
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
        if (data.ProviderGuid != KernelProcessProvider || (int)data.ID != ImageLoadEventId)
        {
            return;
        }

        try
        {
            if (KernelImageEventReader.TryRead(data.EventData(), data.Version, data.TimeStamp.ToUniversalTime(), out var module))
            {
                handle(module);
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
