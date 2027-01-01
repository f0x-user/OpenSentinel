using System.Data.Common;
using OpenSentinel.Analysis;
using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Collections;
using OpenSentinel.Core.Configuration;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.Service;

/// <summary>Was die Analyse als Internet ansieht; in Tests austauschbar. Ohne Angabe <see cref="NetworkScope"/>.</summary>
internal sealed record AnalysisSources(Func<string, bool>? IsExternal = null);

/// <summary>
/// Kapselt die Verhaltensanalyse: Kein Fehler darin hält Überwachung oder Speicherung an. Nach einem Fehler
/// wird eine Lücke vorgemerkt und der Analyzer mit dem gespeicherten Lernstand neu angelegt, höchstens einmal
/// je Minute. Meldet neue und gestiegene Warnungen im Protokoll. Nicht threadsicher.
/// </summary>
internal sealed class AnalysisPipeline
{
    private static readonly TimeSpan RebuildInterval = TimeSpan.FromMinutes(1);
    private const int PauseFactor = 10;
    private static readonly TimeSpan SlowThreshold = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan SlowReportInterval = TimeSpan.FromHours(1);

    private readonly Func<AnalysisSettings> _createSettings;
    private AnalysisSettings? _settings;
    private readonly Func<IReadOnlyList<BaselineEntry>> _baseline;
    private readonly Func<Guid, Alert?>? _stored;
    private readonly DateTime _startUtc;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly BoundedMap<Guid, RiskLevel> _levels = new(5000);
    private List<MonitoringGap> _failures = [];
    private BehaviorAnalyzer? _analyzer;
    private long? _rebuilt;
    private long? _failureReported;
    private long? _slowReported;
    private long _paused;
    private TimeSpan _pause;

    /// <param name="settings">Wird erst hier und unter demselben Fehlerschutz aufgerufen.</param>
    /// <param name="baseline">Der aktuelle Lernstand, für jeden Aufbau neu gelesen.</param>
    /// <param name="stored">Liest eine gespeicherte Warnung nach ihrer Kennung.</param>
    public AnalysisPipeline(
        Func<AnalysisSettings> settings,
        Func<IReadOnlyList<BaselineEntry>> baseline,
        TimeProvider time,
        ILogger logger,
        Func<Guid, Alert?>? stored = null)
    {
        _createSettings = settings;
        _baseline = baseline;
        _stored = stored;
        _time = time;
        _logger = logger;
        _startUtc = time.GetUtcNow().UtcDateTime;
        _analyzer = Create();
    }

    /// <summary>Die laufenden Prozesse; ein neu aufgebauter Analyzer kennt sonst keinen davon.</summary>
    public Func<IEnumerable<ProcessInfo>>? Running { get; set; }

    /// <summary>Ordner, in die nur Administratoren Programme legen können.</summary>
    public static IReadOnlyCollection<string> ProgramDirectories() =>
    [
        .. new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender"),
        }.Where(directory => directory.Length > 0),
    ];

    public static AnalysisSettings CreateSettings(AnalysisOptions options, AnalysisSources sources)
    {
        var systemLibraries = Directory.EnumerateFiles(Environment.SystemDirectory, "*.dll")
            .Select(path => Path.GetFileName(path))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new AnalysisSettings(
            Environment.ProcessId,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            ProgramDirectories(),
            options.AllowedSha256.ToHashSet(StringComparer.OrdinalIgnoreCase),
            systemLibraries.Contains,
            sources.IsExternal,
            options.ReportSignedSystemProfiling);
    }

    public void Observe(ProcessInfo process)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.Observe(process);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void ObserveFile(
        ProcessKey? process, DateTime firstUtc, DateTime lastUtc, string path, string newPath, FileCategory category,
        FileCounters counters, AttributionQuality attribution)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.ObserveFile(process, firstUtc, lastUtc, path, newPath, category, counters, attribution);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void ObserveRegistry(
        ProcessKey? process, DateTime timeUtc, string path, string valueName, RegistryCategory category, RegistryCounters counters,
        AttributionQuality attribution)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.ObserveRegistry(process, timeUtc, path, valueName, category, counters, attribution);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void Observe(NetworkConnection connection)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.Observe(connection);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void Observe(ModuleLoad module, ProcessKey? process, AttributionQuality attribution)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.Observe(module, process, attribution);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void Observe(WmiAccess access, ProcessKey process, AttributionQuality attribution)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.Observe(access, process, attribution);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    public void Observe(MonitoringGap gap)
    {
        if (Analyzer is { } analyzer)
        {
            try
            {
                analyzer.Observe(gap);
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }
    }

    /// <summary>Neue oder geänderte Warnungen und Lernstände; bei einem Fehler nichts.</summary>
    public (IReadOnlyList<Alert> Alerts, IReadOnlyList<BaselineEntry> Baseline) Evaluate(DateTime nowUtc, bool force = false)
    {
        if ((force || _time.GetElapsedTime(_paused) >= _pause) && Analyzer is { } analyzer)
        {
            try
            {
                var started = _time.GetTimestamp();
                var alerts = analyzer.Evaluate(nowUtc, force);
                var duration = _time.GetElapsedTime(started);
                ReportDuration(duration);
                if (analyzer.TakeFailure() is { } failure
                    && (_failureReported is not { } reported || _time.GetElapsedTime(reported) >= RebuildInterval))
                {
                    _failureReported = _time.GetTimestamp();
                    AddFailure(LocalText.Of("gap.operationNotRated", LocalText.Literal(failure.GetType().Name)));
                }

                // Sehr große Prozessbäume dürfen die Verarbeitung nicht aufhalten: höchstens rund ein Zehntel der Zeit.
                (_paused, _pause) = (_time.GetTimestamp(), duration * PauseFactor);
                foreach (var alert in alerts)
                {
                    Report(alert);
                }

                return (alerts, analyzer.TakeBaseline());
            }
            catch (Exception exception)
            {
                Fail(exception);
            }
        }

        return ([], []);
    }

    /// <summary>Seit dem letzten Aufruf aufgetretene Ausfälle der Analyse.</summary>
    public IReadOnlyList<MonitoringGap> TakeFailures()
    {
        if (_failures.Count == 0)
        {
            return [];
        }

        var taken = _failures;
        _failures = [];
        return taken;
    }

    // Nach einem Fehler erst wieder, wenn seit dem letzten Neuaufbau eine Minute vergangen ist.
    private BehaviorAnalyzer? Analyzer
    {
        get
        {
            if (_analyzer is null && (_rebuilt is not { } rebuilt || _time.GetElapsedTime(rebuilt) >= RebuildInterval))
            {
                _rebuilt = _time.GetTimestamp();
                _analyzer = Create();
                Replay();
            }

            return _analyzer;
        }
    }

    private BehaviorAnalyzer? Create()
    {
        try
        {
            _settings ??= _createSettings();
            return new BehaviorAnalyzer(_settings, _baseline(), _startUtc, _stored);
        }
        catch (Exception exception)
        {
            Fail(exception);
            return null;
        }
    }

    private void Replay()
    {
        try
        {
            foreach (var process in Running?.Invoke() ?? [])
            {
                _analyzer?.Observe(process);
            }
        }
        catch (Exception exception)
        {
            Fail(exception);
        }
    }

    // Nur die Art des Fehlers: Die Meldung könnte Pfade enthalten, und das Protokoll können alle lesen.
    private void Fail(Exception exception)
    {
        _analyzer = null;
        AddFailure(LocalText.Of("gap.analysisFailed", LocalText.Literal(exception.GetType().Name)));
    }

    private void AddFailure(LocalText text) =>
        _failures.Add(new MonitoringGap(_time.GetUtcNow().UtcDateTime, GapKind.AnalysisFailed, 1, text));

    private void ReportDuration(TimeSpan duration)
    {
        if (duration > SlowThreshold
            && (_slowReported is not { } reported || _time.GetElapsedTime(reported) >= SlowReportInterval))
        {
            _slowReported = _time.GetTimestamp();
            ServiceLog.SlowAnalysis(_logger, (long)duration.TotalMilliseconds);
        }
    }

    private RiskLevel? StoredLevel(Guid id)
    {
        try
        {
            return _stored?.Invoke(id)?.Level;
        }
        catch (Exception exception) when (exception is DbException or StorageException)
        {
            // Dann lieber doppelt im Protokoll; Speicherfehler meldet das Speichern.
            return null;
        }
    }

    // Ab „mittel“ jede neue Warnung und jeder Anstieg; eine Rücknahme nur, wenn vorher gemeldet wurde.
    private void Report(Alert alert)
    {
        var known = _levels.TryGetValue(alert.Id, out var previous);
        // Nach einem Neustart steht der frühere Stand in der Datenbank; sie bekommt den neuen erst danach.
        if (!known && alert.Level >= RiskLevel.Medium && StoredLevel(alert.Id) is { } saved)
        {
            (known, previous) = (true, saved);
        }

        _levels.Set(alert.Id, alert.Level, out _);
        if (alert.Level == RiskLevel.Information)
        {
            if (known && previous >= RiskLevel.Medium)
            {
                var title = alert.Title.Render(Texts.German);
                ServiceLog.AlertWithdrawn(_logger, title, alert.Id);
            }
        }
        else if (alert.Level >= RiskLevel.Medium && (!known || alert.Level > previous))
        {
            var level = alert.Level switch
            {
                RiskLevel.Medium => LogLevel.Warning,
                RiskLevel.High => LogLevel.Error,
                _ => LogLevel.Critical,
            };
            var name = DisplayText.Level(alert.Level, Texts.German);
            var title = alert.Title.Render(Texts.German);
            ServiceLog.AlertRaised(_logger, level, name, title, alert.Id);
        }
    }
}
