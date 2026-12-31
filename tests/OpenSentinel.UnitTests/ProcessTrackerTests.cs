using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

public class ProcessTrackerTests
{
    private static readonly DateTime T0 = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly ProcessTracker _tracker = new();

    [Fact]
    public void Reused_process_id_yields_separate_processes()
    {
        Apply(Start(100, T0, sequence: 1));
        Apply(Stop(100, T0, T0.AddSeconds(1), 3));
        Apply(Start(100, T0.AddSeconds(2), sequence: 2));

        Assert.Equal(3, Find(100, T0).ExitCode);
        Assert.Null(Find(100, T0.AddSeconds(2)).EndedUtc);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Command_line_is_matched_in_either_order_and_redacted(bool commandLineFirst)
    {
        var start = Start(100, T0);
        var line = Line(100, T0.AddTicks(500), "a.exe --password=geheim");

        Apply(commandLineFirst ? line : start);
        Apply(commandLineFirst ? start : line);

        Assert.Equal("a.exe --password=***", Find(100, T0).CommandLine);
    }

    [Fact]
    public void Command_line_goes_to_the_start_within_the_tolerance()
    {
        Apply(Start(100, T0));
        Apply(Start(100, T0.AddMilliseconds(226)));
        Apply(Line(100, T0.AddMilliseconds(226), "zweiter"));
        Apply(Line(100, T0.AddMilliseconds(100), "keiner"));

        Assert.Null(Find(100, T0).CommandLine);
        Assert.Equal("zweiter", Find(100, T0.AddMilliseconds(226)).CommandLine);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Rundown_command_line_is_matched_by_process_id(bool commandLineFirst)
    {
        var start = Start(100, T0, rundown: true);
        var line = Line(100, T0.AddHours(1), "bestand", rundown: true);

        Apply(commandLineFirst ? line : start);
        Apply(commandLineFirst ? start : line);

        Assert.Equal("bestand", Find(100, T0).CommandLine);
    }

    [Fact]
    public void Rundown_command_line_ignores_processes_that_were_not_alive()
    {
        Apply(Start(100, T0, rundown: true));
        Apply(Stop(100, T0, T0.AddSeconds(1), 0));
        Apply(Start(101, T0.AddHours(2), rundown: true));
        Apply(Line(100, T0.AddHours(1), "a", rundown: true));
        Apply(Line(101, T0.AddHours(1), "b", rundown: true));

        Assert.Null(Find(100, T0).CommandLine);
        Assert.Null(Find(101, T0.AddHours(2)).CommandLine);
    }

    [Fact]
    public void Unmatched_command_line_expires_after_ten_seconds()
    {
        Apply(Line(100, T0, "alt"));
        _tracker.Tick(T0.AddSeconds(10));
        Apply(Start(100, T0));

        Assert.Null(Find(100, T0).CommandLine);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Parent_is_exact_by_sequence_number(bool childFirst)
    {
        var parent = Start(10, T0, sequence: 1);
        var child = Start(11, T0.AddSeconds(1), parent: 10, sequence: 2, parentSequence: 1);

        Apply(childFirst ? child : parent);
        Apply(childFirst ? parent : child);

        var info = Find(11, T0.AddSeconds(1));
        Assert.Equal(new ProcessKey(10, T0), info.ParentKey);
        Assert.Equal(AttributionQuality.Exact, info.ParentAttribution);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Parent_is_inferred_without_sequence_number(bool childFirst)
    {
        var parent = Start(10, T0);
        var child = Start(11, T0.AddSeconds(1), parent: 10);

        Apply(childFirst ? child : parent);
        Apply(childFirst ? parent : child);

        var info = Find(11, T0.AddSeconds(1));
        Assert.Equal(new ProcessKey(10, T0), info.ParentKey);
        Assert.Equal(AttributionQuality.Inferred, info.ParentAttribution);
    }

    [Fact]
    public void Parent_stays_unknown_if_it_cannot_be_the_parent()
    {
        Apply(Start(10, T0.AddSeconds(5)));
        Apply(Start(11, T0, parent: 10));
        // Unbekannte Sequenznummer: die PID allein reicht dann nicht.
        Apply(Start(12, T0.AddSeconds(9), parent: 10, parentSequence: 99));

        Assert.Equal(AttributionQuality.Unknown, Find(11, T0).ParentAttribution);
        Assert.Null(Find(12, T0.AddSeconds(9)).ParentKey);
    }

    [Fact]
    public void Start_and_rundown_are_merged()
    {
        Apply(Start(100, T0, sequence: 1));
        var changed = Apply(Start(100, T0, sequence: 1, rundown: true));

        Assert.Empty(changed);
        Assert.Single(_tracker.RunningKeys);
    }

    [Fact]
    public void Stop_without_start_is_kept_as_incomplete_record()
    {
        var changed = Assert.Single(Apply(Stop(100, T0, T0.AddSeconds(1), 5)));

        Assert.Equal(5, changed.ExitCode);
        Assert.Null(changed.ImagePath);
        Assert.Null(changed.ParentProcessId);
    }

    [Fact]
    public void Late_start_completes_a_record_known_only_by_its_stop()
    {
        Apply(Start(10, T0, sequence: 1));
        var created = T0.AddSeconds(1);
        Apply(Stop(11, created, created.AddSeconds(1), 4));
        Apply(Start(11, created, parent: 10, parentSequence: 1));

        var info = Find(11, created);
        Assert.Equal(new ProcessKey(10, T0), info.ParentKey);
        Assert.Equal(4, info.ExitCode);
    }

    [Fact]
    public void Restart_rundown_closes_only_missing_processes()
    {
        Apply(Start(1, T0));
        Apply(Start(2, T0));
        var restart = T0.AddMinutes(1);
        _tracker.BeginRundown(restart);
        Apply(Start(1, T0, rundown: true));
        Apply(Start(3, restart.AddSeconds(1)));

        Assert.Empty(_tracker.Tick(restart.AddSeconds(4)));
        var closed = Assert.Single(_tracker.Tick(restart.AddSeconds(5)));

        Assert.Equal(2, closed.Key.ProcessId);
        Assert.Equal(restart, closed.EndedUtc);
        Assert.Null(closed.ExitCode);
        Assert.Equal(2, _tracker.RunningKeys.Count());
        Assert.False(_tracker.IsRundownPending);
    }

    [Fact]
    public void Late_rundown_reopens_a_wrongly_closed_process()
    {
        Apply(Start(1, T0));
        _tracker.BeginRundown(T0);
        _tracker.Tick(T0.AddSeconds(5));
        Apply(Start(1, T0, rundown: true));

        Assert.Null(Find(1, T0).EndedUtc);
    }

    [Fact]
    public void Ended_processes_are_forgotten_after_five_minutes()
    {
        Apply(Stop(100, T0, T0, 0));

        _tracker.Tick(T0.AddMinutes(4));
        Assert.NotNull(_tracker.Find(new ProcessKey(100, T0)));
        _tracker.Tick(T0.AddMinutes(5));
        Assert.Null(_tracker.Find(new ProcessKey(100, T0)));
    }

    [Fact]
    public void Number_of_ended_processes_is_limited()
    {
        for (var i = 0; i <= ProcessTracker.MaxEnded; i++)
        {
            _tracker.Apply(Stop(i, T0, T0, 0), T0);
        }

        _tracker.Tick(T0);

        Assert.Null(_tracker.Find(new ProcessKey(0, T0)));
        Assert.NotNull(_tracker.Find(new ProcessKey(1, T0)));
    }

    [Fact]
    public void Process_is_found_by_process_id_and_time()
    {
        Apply(Start(100, T0));
        Apply(Stop(100, T0, T0.AddSeconds(1), 0));
        Apply(Start(100, T0.AddSeconds(5)));

        Assert.Equal((new ProcessKey(100, T0), AttributionQuality.Exact), _tracker.FindByProcessId(100, T0.AddSeconds(1)));
        Assert.Equal((new ProcessKey(100, T0), AttributionQuality.Inferred), _tracker.FindByProcessId(100, T0.AddSeconds(3)));
        Assert.Equal((new ProcessKey(100, T0.AddSeconds(5)), AttributionQuality.Exact), _tracker.FindByProcessId(100, T0.AddHours(1)));
        Assert.Equal((null, AttributionQuality.Unknown), _tracker.FindByProcessId(100, T0.AddTicks(-1)));
        Assert.Equal((null, AttributionQuality.Unknown), _tracker.FindByProcessId(101, T0));
    }

    private IReadOnlyList<ProcessInfo> Apply(ProcessEvent processEvent) => _tracker.Apply(processEvent, T0);

    private ProcessInfo Find(int processId, DateTime created) => _tracker.Find(new ProcessKey(processId, created))!;

    private static ProcessStarted Start(
        int processId, DateTime created, int parent = 0, ulong? sequence = null, ulong? parentSequence = null, bool rundown = false) =>
        new(created, processId, sequence, created, parent, parentSequence, 1, false, @"C:\a.exe", rundown);

    private static ProcessStopped Stop(int processId, DateTime created, DateTime exited, int code) =>
        new(exited, processId, null, created, exited, code);

    private static CommandLineObserved Line(int processId, DateTime time, string text, bool rundown = false) =>
        new(time, processId, text, rundown);
}
