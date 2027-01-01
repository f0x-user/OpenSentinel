using OpenSentinel.Core.Messages;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Export;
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

/// <summary>Keine Dialoge, kein Prozess und keine Abfrage nach Adminrechten.</summary>
internal sealed class FakeExportShell : IExportShell
{
    /// <summary>Antworten auf die Hinweise der Reihe nach; ohne Eintrag „OK“.</summary>
    public Queue<bool> Answers { get; } = [];

    public List<string> Confirmations { get; } = [];

    public List<string> SuggestedNames { get; } = [];

    public string? Target { get; set; } = @"C:\Users\Test\Documents\export.zip";

    public List<(string Executable, IReadOnlyList<string> Arguments)> Runs { get; } = [];

    public Func<Task<int>> Run { get; set; } = () => Task.FromResult(0);

    public List<string> Opened { get; } = [];

    public Exception? OpenFailure { get; set; }

    public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase) { SampleData.ServicePath };

    public Dictionary<string, string> Variables { get; } = [];

    public bool Confirm(string title, string text)
    {
        Confirmations.Add(text);
        return !Answers.TryDequeue(out var answer) || answer;
    }

    public string? PickTarget(string title, string suggestedName)
    {
        SuggestedNames.Add(suggestedName);
        return Target;
    }

    public Task<int> RunElevatedAsync(string executable, IReadOnlyList<string> arguments)
    {
        Runs.Add((executable, arguments));
        return Run();
    }

    public void OpenFolder(string folder)
    {
        if (OpenFailure is not null)
        {
            throw OpenFailure;
        }

        Opened.Add(folder);
    }

    public bool FileExists(string path) => Files.Contains(path);

    // „N:“ ist in den Tests ein Netzlaufwerk.
    public DriveType DriveType(string root) => root.StartsWith('N') ? System.IO.DriveType.Network : System.IO.DriveType.Fixed;

    public string? EnvironmentVariable(string name) => Variables.GetValueOrDefault(name);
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
