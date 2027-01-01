using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using OpenSentinel.Core.Alerts;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Processes;
using OpenSentinel.Core.Text;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

/// <summary>Sprachneutrales Speichern: Suche in jeder Sprache und Bestand aus Schema 7.</summary>
public sealed class LanguageStorageTests : IDisposable
{
    private static readonly DateTime Now = DateTime.UtcNow;
    private static readonly System.Globalization.CultureInfo English = Texts.Culture("en")!;
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Suche_findet_Titel_Begruendung_und_Luecke_in_jeder_Sprache()
    {
        using var store = Open();
        store.Save(
            [],
            [new MonitoringGap(Now, GapKind.AnalysisFailed, 1, LocalText.Of("gap.inventoryTimeout"))],
            alerts: [Alert(LocalText.Of("title.Persistence"), LocalText.Sentences([LocalText.Of("limit.checkPending")]))]);
        using var history = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));

        foreach (var culture in new[] { Texts.German, English })
        {
            Assert.Equal(TimelineKind.Alert, Assert.Single(Search(history, Texts.Get("title.Persistence", culture))).Kind);
            Assert.Equal(TimelineKind.Alert, Assert.Single(Search(history, Texts.Get("limit.checkPending", culture))).Kind);
            Assert.Equal(TimelineKind.Gap, Assert.Single(Search(history, Texts.Get("gap.inventoryTimeout", culture))).Kind);
        }

        // Kennungen und Feldnamen des JSON sind kein Suchtext.
        Assert.Empty(Search(history, "title.Persistence"));
        Assert.Empty(Search(history, "\"k\""));
        Assert.Empty(Search(history, "' OR 1=1 --"));
    }

    [Fact]
    public void Datenbank_mit_Schema_7_bleibt_lesbar_und_durchsuchbar()
    {
        var alert = Alert(LocalText.Literal("Alter Titel"), LocalText.Literal("Alte Begründung mit 100% {0}."));
        var gap = new MonitoringGap(Now, GapKind.EventsLost, 3, LocalText.Literal("Alte Lücke."), Source: GapSource.File);
        using (var store = Open())
        {
            store.Save([], [gap], alerts: [alert]);
        }

        Downgrade();

        using (var history = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30)))
        {
            Check(history);
        }

        using (var store = Open())
        {
            Assert.Equivalent(alert, Assert.Single(store.ReadAlerts()), strict: true);
            Assert.Equal(gap, Assert.Single(store.ReadGaps()));
        }

        Assert.Equal(9L, Scalar("PRAGMA user_version"));
        using var upgraded = new HistoryReader(_temp.Path, TimeSpan.FromSeconds(30));
        Check(upgraded);

        void Check(HistoryReader history)
        {
            var details = history.ReadAlert(alert.Id)!.Alert;
            Assert.Equal(alert.Reason, details.Reason);
            Assert.Equal(alert.Steps[0].Text, details.Steps[0].Text);
            Assert.Equal(alert.Caveats, details.Caveats);
            Assert.Equal("Alte Begründung mit 100% {0}.", details.Reason.Render(English));
            Assert.Equal(TimelineKind.Alert, Assert.Single(Search(history, "mit 100%")).Kind);
            Assert.Equal(TimelineKind.Gap, Assert.Single(Search(history, "Alte Lücke")).Kind);
        }
    }

    private static IReadOnlyList<TimelineEntry> Search(HistoryReader history, string term) => history.ReadTimeline(
        new TimelineRequest(Now.AddHours(-1), Now.AddHours(1), [TimelineKind.Alert, TimelineKind.Gap], term, null, 100)).Entries;

    private static Alert Alert(LocalText title, LocalText reason) => new(
        Guid.NewGuid(), Now, Now, Now, RiskLevel.High, Confidence.Medium, 75, title, new ProcessKey(5, Now.AddMinutes(-3)), @"C:\a.exe",
        reason,
        [
            new AlertStep(
                Now, StatementKind.Observation, null, 0, null, "p", LocalText.Literal("Alter Schritt."), [], 0, null, null,
                AttributionQuality.Exact),
        ],
        [LocalText.Literal("Alte Einschränkung.")], 1);

    private ProcessStore Open() => new(_temp.Path, 100 * 1024 * 1024, 7, TimeProvider.System);

    private SqliteConnection Connect()
    {
        var connection = new SqliteConnection($"Data Source={_temp.File(ProcessStore.FileName)};Pooling=False");
        connection.Open();
        return connection;
    }

    private object? Scalar(string sql)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    // So hat Schema 7 gespeichert: fertige Sätze statt JSON, in den Spalten wie in den Einzelheiten.
    private void Downgrade()
    {
        using var buffer = new MemoryStream((byte[])Scalar("SELECT details FROM alerts")!);
        using var reader = new StreamReader(new GZipStream(buffer, CompressionMode.Decompress), Encoding.UTF8);
        var details = JsonNode.Parse(reader.ReadToEnd())!.AsObject();
        var step = details.First(property => property.Key.Equals("steps", StringComparison.OrdinalIgnoreCase)).Value![0]!.AsObject();
        var text = step.First(property => property.Key.Equals("text", StringComparison.OrdinalIgnoreCase)).Key;
        step[text] = "Alter Schritt.";
        var caveats = details.First(property => property.Key.Equals("caveats", StringComparison.OrdinalIgnoreCase)).Value!.AsArray();
        caveats[0] = "Alte Einschränkung.";

        using var connection = Connect();
        using var update = connection.CreateCommand();
        update.CommandText = """
            UPDATE alerts SET title = 'Alter Titel', reason = 'Alte Begründung mit 100% {0}.', details = $details;
            UPDATE monitoring_gaps SET text = 'Alte Lücke.';
            PRAGMA user_version = 7
            """;
        update.Parameters.AddWithValue("$details", details.ToJsonString());
        update.ExecuteNonQuery();
    }
}
