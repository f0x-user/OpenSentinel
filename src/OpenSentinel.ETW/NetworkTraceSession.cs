using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>Sitzung der Netzwerküberwachung. <paramref name="handle"/> läuft im Verarbeitungsthread der Sitzung.</summary>
public sealed class NetworkTraceSession(TraceSessionNames names, Action<NetworkEvent> handle) : TraceSessionBase
{
    // IPv4 (0x10) und IPv6 (0x20).
    private const ulong NetworkKeywords = 0x30;
    private static readonly Guid KernelNetworkProvider = new("7dd42a49-5329-4832-8dfd-43d979153a88");
    private static readonly Guid DnsClientProvider = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");

    // 14/30, 17, 18/34 und 49 fehlen absichtlich: 18/34 wiederholt 11/27 und würde doppelt zählen.
    private static readonly int[] NetworkEventIds = [10, 11, 12, 13, 15, 16, 42, 43, 26, 27, 28, 29, 31, 32, 58, 59];
    private static readonly int[] DnsEventIds = [3018, 3020];

    public override void Start()
    {
        try
        {
            var session = Own(new TraceEventSession(names.NetworkSession));
            session.BufferSizeMB = 64;
            session.EnableProvider(
                KernelNetworkProvider,
                TraceEventLevel.Informational,
                NetworkKeywords,
                new TraceEventProviderOptions { EventIDsToEnable = NetworkEventIds });
            session.EnableProvider(
                DnsClientProvider, TraceEventLevel.Informational, 0, new TraceEventProviderOptions { EventIDsToEnable = DnsEventIds });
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
        var isDns = data.ProviderGuid == DnsClientProvider;
        if ((!isDns && data.ProviderGuid != KernelNetworkProvider)
            || Array.IndexOf(isDns ? DnsEventIds : NetworkEventIds, (int)data.ID) < 0)
        {
            return;
        }

        try
        {
            NetworkEvent? result = null;
            var time = data.TimeStamp.ToUniversalTime();
            if (isDns)
            {
                if (DnsClientEventReader.TryRead((int)data.ID, data.Version, data.EventData(), time, data.ProcessID, out var answer))
                {
                    result = answer;
                }
            }
            else if (KernelNetworkEventReader.TryRead((int)data.ID, data.Version, data.EventData(), time, out var traffic))
            {
                result = traffic;
            }

            if (result is null)
            {
                CountReadError();
            }
            else
            {
                handle(result);
            }
        }
        // Eine Ausnahme im Rückruf würde die Verarbeitung der Sitzung abbrechen; sie wird stattdessen gezählt.
        catch (Exception)
        {
            CountReadError();
        }
    }
}
