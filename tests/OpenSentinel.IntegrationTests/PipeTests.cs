using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;
using OpenSentinel.Service;
using OpenSentinel.Storage;
using OpenSentinel.UI.Connection;
using OpenSentinel.UI.Settings;
using OpenSentinel.UI.ViewModels;

namespace OpenSentinel.IntegrationTests;

/// <summary>Dienst und Client der Oberfläche über eine echte Pipe, ohne ETW.</summary>
[Collection("ETW")]
public sealed class PipeTests : IAsyncDisposable
{
    // Ein Konto, das es auf diesem Rechner nicht gibt.
    private const string Stranger = "S-1-5-21-1-2-3-1001";

    private static readonly SecurityIdentifier Me = WindowsIdentity.GetCurrent().User!;

    private readonly TestEnvironment _environment = new();
    private readonly CapturedLog _log = new();
    private readonly ActivityBuffer _buffer = new();
    private readonly PipeEndpoint _endpoint = new($"OpenSentinel-Test-{Guid.NewGuid():N}", Me);
    private PipeServer? _server;

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    public async ValueTask DisposeAsync()
    {
        if (_server is not null)
        {
            await _server.StopAsync(CancellationToken.None);
            _server.Dispose();
        }

        _environment.Dispose();
    }

    [Fact]
    public async Task Every_request_is_answered()
    {
        var process = new ProcessInfo { Key = new ProcessKey(7, DateTime.UtcNow.AddMinutes(-1)), ImagePath = @"C:\ü.exe" };
        var alert = Alert(RiskLevel.High);
        using var store = CreateStore();
        store.Save([process], [], alerts: [alert]);
        await StartAsync();
        _buffer.Running[GapSource.Network] = true;
        using var client = Client();

        var status = await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
        var processes = await client.SendAsync<ProcessesResponse>(new ProcessesRequest(), Token);
        var details = await client.SendAsync<ProcessDetailsResponse>(new ProcessDetailsRequest(processes.Processes[0].Key), Token);
        var timeline = await client.SendAsync<TimelineResponse>(
            new TimelineRequest(DateTime.UtcNow.AddHours(-1), DateTime.UtcNow, [TimelineKind.ProcessStart, TimelineKind.Alert], null, null, 10), Token);
        var alerts = await client.SendAsync<AlertsResponse>(new AlertsRequest(), Token);
        var full = await client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(alert.Id), Token);

        Assert.Equal((MonitoringState.Running, 1, PipeProtocol.Version), (status.Monitoring, status.RunningProcesses, status.ProtocolVersion));
        Assert.Equal(new SourceStatus(GapSource.Network, true), Assert.Single(status.Sources));
        Assert.Equal(status.AlertsRevision, alerts.Revision);
        Assert.Equivalent(process, details.Process, strict: true);
        Assert.Equal(2, timeline.Entries.Count);
        Assert.Equal(alert.Id, Assert.Single(alerts.Alerts).Id);
        Assert.Equivalent(alert, full.Alert, strict: true);
        Assert.Equal(PipeError.NotFound, (await Assert.ThrowsAsync<RequestException>(
            () => client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(Guid.NewGuid()), Token))).Error);
    }

    /// <summary>Die Oberfläche ohne Fenster an einem echten Dienstzugang: anzeigen, öffnen, bestätigen, Ausfall.</summary>
    [Fact]
    public async Task User_interface_works_against_the_real_server()
    {
        var alert = Alert(RiskLevel.High);
        using var store = CreateStore();
        store.Save([new ProcessInfo { Key = new ProcessKey(7, DateTime.UtcNow), ImagePath = @"C:\ü.exe" }], [], alerts: [alert]);
        await StartAsync();
        _buffer.Running[GapSource.Process] = true;
        await using var inspector = new FileInspector();
        var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, _log);
        using var poll = Client();
        using var action = Client();
        var settings = new SettingsViewModel(
            new UiSettingsStore(Path.Combine(_environment.DataDirectory, "ui.json")), new RegistryAutostart("unbenutzt", @"Software\OpenSentinel-Test-Fehlt"),
            new RegistryWindowsNotifications(@"Software\OpenSentinel-Test-Fehlt"));
        var main = new MainViewModel(poll, action, TimeProvider.System, settings) { IsWindowVisible = true };
        var updates = 0;
        main.AlertsUpdated += _ => updates++;

        await main.RefreshAsync();
        await main.RefreshAsync();

        Assert.Equal((Health.Ok, TrayState.Alert, 1), (main.Health, main.TrayState, updates));
        main.SelectedPage = PageKind.Processes;
        await main.RefreshAsync();
        Assert.Single(main.Processes.Rows);
        await main.Timeline.SearchAsync();
        Assert.Equal(2, main.Timeline.Rows.Count);

        var answer = action.SendAsync<AcknowledgeResponse>(new AcknowledgeRequest(alert.Id, RiskLevel.High), Token);
        recorder.Acknowledge(await _buffer.Acknowledgements.Reader.ReadAsync(Token), DateTime.UtcNow);
        Assert.True((await answer).IsAcknowledged);
        await main.RefreshAsync();
        Assert.Equal((TrayState.Ok, 2), (main.TrayState, updates));

        await _server!.StopAsync(Token);
        await main.RefreshAsync();
        Assert.Equal((Health.Down, true), (main.Health, main.IsStale));
    }

    [Fact]
    public async Task Acknowledgement_is_stored_by_the_single_writer()
    {
        var alert = Alert(RiskLevel.High);
        using var store = CreateStore();
        store.Save([], [], alerts: [alert]);
        await StartAsync();
        using var client = Client();
        await using var inspector = new FileInspector();
        var recorder = new ProcessRecorder(store, new DevicePathResolver(), inspector, _log);

        Assert.False(await AcknowledgeAsync(RiskLevel.Medium));
        Assert.DoesNotContain(_log.Entries, entry => entry.Message.Contains("bestätigt", StringComparison.Ordinal));
        Assert.True(await AcknowledgeAsync(RiskLevel.High));
        Assert.True(await AcknowledgeAsync(RiskLevel.High));

        // Wiederholtes Bestätigen füllt das Protokoll nicht.
        Assert.Single(_log.Entries, entry => entry.Message.Contains($"bestätigt. Kennung {alert.Id}", StringComparison.Ordinal));
        Assert.NotNull((await client.SendAsync<AlertDetailsResponse>(new AlertDetailsRequest(alert.Id), Token)).AcknowledgedUtc);

        async Task<bool> AcknowledgeAsync(RiskLevel seen)
        {
            var answer = client.SendAsync<AcknowledgeResponse>(new AcknowledgeRequest(alert.Id, seen), Token);
            recorder.Acknowledge(await _buffer.Acknowledgements.Reader.ReadAsync(Token), DateTime.UtcNow);
            return (await answer).IsAcknowledged;
        }
    }

    [Theory]
    [InlineData(null, MonitoringState.Starting)]
    [InlineData(false, MonitoringState.Unavailable)]
    public async Task Without_data_only_the_status_is_answered(bool? ready, MonitoringState expected)
    {
        await StartAsync(ready: ready);
        using var client = Client();

        Assert.Equal(expected, (await client.SendAsync<StatusResponse>(new StatusRequest(), Token)).Monitoring);
        Assert.Equal(PipeError.NoData, (await Assert.ThrowsAsync<RequestException>(
            () => client.SendAsync<AlertsResponse>(new AlertsRequest(), Token))).Error);
    }

    [Fact]
    public void Other_users_cannot_open_the_pipe()
    {
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Administratoren haben an dieser Stelle Zugriff.");
        using var pipe = (_endpoint with { TestAccount = null }).Create(new SecurityIdentifier(Stranger), first: true);

        Assert.Throws<UnauthorizedAccessException>(() => Connect(_endpoint.Name).Dispose());
    }

    [Fact]
    public async Task Other_users_with_an_open_handle_get_no_answer()
    {
        // Die Zugriffsliste lässt das Testkonto zu; abgewiesen wird erst durch den Vergleich der SID.
        await StartAsync(user: Stranger);
        using var client = Client();

        var exception = await Assert.ThrowsAsync<ConnectionException>(
            () => client.SendAsync<StatusResponse>(new StatusRequest(), Token));

        Assert.Equal(ConnectionFailure.Broken, exception.Failure);
        Assert.Contains(_log.Entries, entry => entry.Message.Contains("Nicht der berechtigte Benutzer", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Anonymous_clients_get_no_answer()
    {
        await StartAsync();
        await using var pipe = Connect(_endpoint.Name, TokenImpersonationLevel.Anonymous);

        await pipe.WriteAsync(PipeProtocol.ToFrame(new StatusRequest()), Token);

        await AssertClosedAsync(pipe);
    }

    [Fact]
    public async Task Access_over_the_network_is_refused()
    {
        await StartAsync();

        // Über den Rechnernamen läuft die Verbindung auch lokal über SMB. Je nach System fehlt der Zugriff oder der Weg.
        Assert.ThrowsAny<Exception>(() => Connect(_endpoint.Name, host: Environment.MachineName).Dispose());
        using var client = Client();
        await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
    }

    [Fact]
    public async Task Malformed_messages_end_the_connection_but_not_the_server()
    {
        await StartAsync();
        byte[][] messages =
        [
            [0xFF, 0xFF, 0xFF, 0x7F],
            [0, 0, 0, 0],
            [3, 0, 0, 0, 1, 2, 3],
            [.. BitConverter.GetBytes(18), .. Encoding.UTF8.GetBytes("""{"type":"unknown"}""")],
        ];
        foreach (var message in messages)
        {
            await using var pipe = Connect(_endpoint.Name);
            await pipe.WriteAsync(message, Token);
            await AssertClosedAsync(pipe);
        }

        using var client = Client();
        await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
        // Gedrosselt: eine Zeile für alle.
        Assert.Single(_log.Entries, entry => entry.Message.Contains("abgewiesen", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Connections_are_limited_and_reused()
    {
        await StartAsync();
        var pipes = Enumerable.Range(0, PipeEndpoint.MaxConnections).Select(_ => Connect(_endpoint.Name)).ToList();

        Assert.Throws<TimeoutException>(() => Connect(_endpoint.Name).Dispose());

        pipes.ForEach(pipe => pipe.Dispose());
        for (var i = 0; i < 3 * PipeEndpoint.MaxConnections; i++)
        {
            using var client = Client();
            await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
        }
    }

    [Fact]
    public async Task Connecting_and_leaving_at_once_does_not_stop_the_server()
    {
        await StartAsync();

        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(
            () =>
            {
                for (var i = 0; i < 1000; i++)
                {
                    try
                    {
                        Connect(_endpoint.Name).Dispose();
                    }
                    catch (TimeoutException)
                    {
                    }
                }
            },
            Token)));

        using var client = Client();
        await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
        Assert.DoesNotContain(_log.Entries, entry => entry.Message.Contains("kann nicht geöffnet werden", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Client_reconnects_after_the_server_closed()
    {
        await StartAsync();
        using var client = Client();
        await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
        await _server!.StopAsync(Token);
        _server.Dispose();
        await StartAsync();

        await client.SendAsync<StatusResponse>(new StatusRequest(), Token);
    }

    [Fact]
    public async Task Client_refuses_a_pipe_of_an_ordinary_program()
    {
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Mit Administratorrechten gehört die Pipe den Administratoren.");
        await using var fake = _endpoint.Create(Me, first: true);
        var connected = fake.WaitForConnectionAsync(Token);
        using var client = new SentinelClient(_endpoint.Name, SentinelClient.IsPrivileged);

        var exception = await Assert.ThrowsAsync<ConnectionException>(
            () => client.SendAsync<StatusResponse>(new StatusRequest(), Token));

        Assert.Equal(ConnectionFailure.UntrustedServer, exception.Failure);
        await connected;
        // Es kam keine Nachricht an.
        Assert.Null(await PipeProtocol.ReadFrameAsync(fake, 100, Token));
    }

    [Fact]
    public async Task Missing_service_is_recognized()
    {
        using var client = Client();

        var exception = await Assert.ThrowsAsync<ConnectionException>(
            () => client.SendAsync<StatusResponse>(new StatusRequest(), Token));

        Assert.Equal(ConnectionFailure.NotRunning, exception.Failure);
    }

    [Fact]
    public void Name_is_reserved_for_administrators_and_never_shared()
    {
        using var first = _endpoint.Create(Me, first: true);
        Assert.Throws<IOException>(() => _endpoint.Create(Me, first: true));

        if (!Environment.IsPrivilegedProcess)
        {
            var reserved = new PipeEndpoint($@"ProtectedPrefix\Administrators\OpenSentinel-Test-{Guid.NewGuid():N}", Me);
            Assert.True(reserved.RequiresPrivileges);
            Assert.Throws<IOException>(() => reserved.Create(Me, first: true));
        }
    }

    [Fact]
    public void Access_list_contains_only_the_service_and_one_user()
    {
        Assert.True(new PipeEndpoint().RequiresPrivileges);
        var security = new PipeEndpoint().CreateSecurity(new SecurityIdentifier(Stranger));

        Assert.True(security.AreAccessRulesProtected);
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>()
            .Select(rule => (rule.IdentityReference.Value, rule.AccessControlType, rule.PipeAccessRights & ~PipeAccessRights.Synchronize))
            .ToHashSet();
        Assert.Equal(
            new HashSet<(string, AccessControlType, PipeAccessRights)>
            {
                ("S-1-5-2", AccessControlType.Deny, PipeAccessRights.FullControl & ~PipeAccessRights.Synchronize),
                ("S-1-5-18", AccessControlType.Allow, PipeAccessRights.FullControl & ~PipeAccessRights.Synchronize),
                ("S-1-5-32-544", AccessControlType.Allow, PipeAccessRights.FullControl & ~PipeAccessRights.Synchronize),
                (Stranger, AccessControlType.Allow, PipeAccessRights.ReadWrite),
            },
            rules);
        Assert.False(PipeAccessRights.ReadWrite.HasFlag(PipeAccessRights.CreateNewInstance));
    }

    [Fact]
    public async Task Without_a_user_there_is_no_pipe()
    {
        await StartAsync(user: "");
        using var client = Client();

        Assert.Equal(ConnectionFailure.NotRunning, (await Assert.ThrowsAsync<ConnectionException>(
            () => client.SendAsync<StatusResponse>(new StatusRequest(), Token))).Failure);
        Assert.Contains(_log.Entries, entry => entry.Message.Contains("AllowedUserSid", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Whole_service_is_reachable_through_the_protected_pipe()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        var name = $@"ProtectedPrefix\Administrators\OpenSentinel-Test-{Guid.NewGuid():N}";
        using var host = ServiceHost.Build(
            [$"--OpenSentinel:Storage:DataDirectory={_environment.DataDirectory}", $"--OpenSentinel:Interface:AllowedUserSid={Me}"],
            services => services.AddSingleton(_environment.SessionNames).AddSingleton(new PipeEndpoint(name)));
        await host.StartAsync(Token);
        try
        {
            using var client = new SentinelClient(name, SentinelClient.IsPrivileged);
            StatusResponse status;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));
            do
            {
                await Task.Delay(500, timeout.Token);
                try
                {
                    status = await client.SendAsync<StatusResponse>(new StatusRequest(), timeout.Token);
                }
                catch (ConnectionException exception) when (exception.Failure == ConnectionFailure.NotRunning)
                {
                    status = null!;
                }
            }
            while (status is not { RunningProcesses: > 20, Sources.Count: 6 } || status.Sources.Any(source => !source.IsRunning));

            // Der Startbestand wird stückweise gespeichert; bis er vollständig ist, können Prozesse fehlen.
            // Fehlt dieser hier dauerhaft, bricht die Zeitgrenze den Test ab.
            while (!(await client.SendAsync<ProcessesResponse>(new ProcessesRequest(), timeout.Token))
                .Processes.Any(process => process.Key.ProcessId == Environment.ProcessId))
            {
                await Task.Delay(500, timeout.Token);
            }
        }
        finally
        {
            await host.StopAsync(CancellationToken.None);
        }
    }

    /// <summary>
    /// Der Dienst als eigenes Programm. Im Testprozess sind alle Bibliotheken schon geladen; nur so fällt auf, wenn
    /// der Dienst unter der Identität des Clients eine nachladen müsste.
    /// </summary>
    [Fact]
    public async Task Service_program_accepts_the_registered_user()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");
        var running = Process.GetProcessesByName("OpenSentinel.Service");
        Array.ForEach(running, process => process.Dispose());
        Assert.SkipUnless(running.Length == 0, "Der Dienst läuft bereits, seine Sitzungen bleiben unberührt.");

        using var service = Process.Start(new ProcessStartInfo(
            TestEnvironment.ServiceProgram,
            [$"--OpenSentinel:Storage:DataDirectory={_environment.DataDirectory}", $"--OpenSentinel:Interface:AllowedUserSid={Me}"])
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;
        try
        {
            using var client = new SentinelClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));
            StatusResponse? status = null;
            while (status is null)
            {
                await Task.Delay(500, timeout.Token);
                try
                {
                    status = await client.SendAsync<StatusResponse>(new StatusRequest(), timeout.Token);
                }
                catch (ConnectionException exception) when (exception.Failure == ConnectionFailure.NotRunning)
                {
                    Assert.False(service.HasExited);
                }
            }

            Assert.Equal(PipeProtocol.Version, status.ProtocolVersion);
        }
        finally
        {
            service.Kill();
            await service.WaitForExitAsync(CancellationToken.None);
            var names = new TraceSessionNames();
            foreach (var name in new[]
            {
                names.CoreSession, names.SystemSession, names.FileSession, names.RegistrySession,
                names.InventorySession, names.NetworkSession, names.ModuleSession, names.WmiSession,
            })
            {
                TestEnvironment.StopSession(name);
            }
        }
    }

    private static NamedPipeClientStream Connect(
        string name, TokenImpersonationLevel level = TokenImpersonationLevel.Identification, string host = ".")
    {
        var pipe = new NamedPipeClientStream(
            host, name, PipeAccessRights.ReadWrite, PipeOptions.Asynchronous, level, HandleInheritability.None);
        try
        {
            pipe.Connect(1000);
            return pipe;
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    // Der Dienst trennt ohne Antwort; je nach Zeitpunkt endet der Datenstrom oder die Pipe ist zerbrochen.
    private static async Task AssertClosedAsync(NamedPipeClientStream pipe)
    {
        try
        {
            Assert.Equal(0, await pipe.ReadAsync(new byte[1], Token));
        }
        catch (IOException)
        {
        }
    }

    private SentinelClient Client() => new(_endpoint.Name, _ => true);

    private ProcessStore CreateStore()
    {
        Directory.CreateDirectory(_environment.DataDirectory);
        return _environment.OpenStore();
    }

    private async Task StartAsync(string? user = null, bool? ready = true)
    {
        if (!File.Exists(Path.Combine(_environment.DataDirectory, ProcessStore.FileName)))
        {
            CreateStore().Dispose();
        }

        if (ready is { } value)
        {
            _buffer.Ready.TrySetResult(value);
        }

        var handler = new RequestHandler(
            _buffer,
            Options.Create(new StorageOptions { DataDirectory = _environment.DataDirectory }),
            Options.Create(new AnalysisOptions()),
            Options.Create(new PacketCaptureOptions()));
        _server = new PipeServer(
            _endpoint, handler, Options.Create(new InterfaceOptions { AllowedUserSid = user ?? Me.Value }), LoggerFactory.Create(builder => builder.AddProvider(_log)).CreateLogger<PipeServer>());
        await _server.StartAsync(Token);
    }

    private static Alert Alert(RiskLevel level)
    {
        var now = DateTime.UtcNow;
        var key = new ProcessKey(5, now);
        static Core.Text.LocalText L(string text) => Core.Text.LocalText.Literal(text);
        return new Alert(
            Guid.NewGuid(), now, now, now, level, Confidence.Medium, 75, L("Titel"), key, @"C:\a.exe", L("Grund"),
            [new AlertStep(now, StatementKind.Observation, IndicatorKind.ManyPersonalFiles, 20, key, "p", L("t"), ["f"], 1, "z", 5, AttributionQuality.Exact)],
            [L("Einschränkung")], 1);
    }
}
