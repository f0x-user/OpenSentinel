using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Settings;

namespace OpenSentinel.UnitTests;

/// <summary>Antwortet ohne Pipe. Merkt sich alle Anfragen.</summary>
internal sealed class FakeClient : ISentinelClient
{
    public List<PipeRequest> Requests { get; } = [];

    /// <summary>Liefert die Antwort; eine Ausnahme wird zum Fehler der Anfrage.</summary>
    public Func<PipeRequest, CancellationToken, Task<PipeResponse>> Answer { get; set; }

    public FakeClient()
        : this(SampleData.Answer)
    {
    }

    public FakeClient(Func<PipeRequest, PipeResponse> answer) => Answer = (request, _) => Task.FromResult(answer(request));

    public async Task<T> SendAsync<T>(PipeRequest request, CancellationToken cancellationToken = default)
        where T : PipeResponse
    {
        Requests.Add(request);
        var response = await Answer(request, cancellationToken);
        return response as T ?? throw new RequestException(((ErrorResponse)response).Error);
    }

    public int Count<T>() => Requests.OfType<T>().Count();
}

/// <summary>Feste Uhr in einer festen Zeitzone mit zwei Stunden Versatz.</summary>
internal sealed class FixedTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(SampleData.Now);

    public override TimeZoneInfo LocalTimeZone { get; } =
        TimeZoneInfo.CreateCustomTimeZone("Test", TimeSpan.FromHours(2), "Test", "Test");

    public override DateTimeOffset GetUtcNow() => Now;
}

internal sealed class FakeWindowsNotifications : IWindowsNotifications
{
    public bool Disabled { get; set; }

    public Exception? Failure { get; set; }

    public bool AreDisabled => Failure is null ? Disabled : throw Failure;
}

internal sealed class FakeAutostart : IAutostart
{
    public bool IsEnabled { get; private set; }

    public Exception? Failure { get; set; }

    public void SetEnabled(bool enabled)
    {
        if (Failure is not null)
        {
            throw Failure;
        }

        IsEnabled = enabled;
    }
}
