using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;

namespace OpenSentinel.UI.ViewModels;

public sealed record Fact(string Label, string Value);

public sealed record ConnectionRow(string Time, string Protocol, string Remote, string Host, string Traffic, string Quality);

public sealed record DnsRow(string Time, string Name, string Result, string Count, string Quality);

public sealed record AccessRow(string Time, string Target, string Actions, string Quality);

/// <summary>Alle Angaben zu einem Prozess in Anzeigeform.</summary>
public sealed record ProcessDetail(
    string Title,
    IReadOnlyList<Fact> Facts,
    IReadOnlyList<ConnectionRow> Connections,
    IReadOnlyList<DnsRow> DnsQueries,
    IReadOnlyList<AccessRow> Files,
    IReadOnlyList<AccessRow> Registry,
    bool IsTruncated)
{
    private const string Summarized = "zusammengefasst";

    public static ProcessDetail From(ProcessDetailsResponse response, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(response);
        var process = response.Process;
        var parent = process.ParentKey?.ProcessId ?? process.ParentProcessId;
        List<Fact> facts =
        [
            new("Pfad", process.ImagePath is null ? "unbekannt" : Format.Text(process.ImagePath)),
            new("Kommandozeile", process.CommandLine is null ? "nicht bekannt" : Format.Text(process.CommandLine)),
            new("Elternprozess", parent is null ? "unbekannt" : $"PID {parent} (Zuordnung {Format.Quality(process.ParentAttribution)})"),
            new("Start", Format.Time(process.Key.CreatedUtc, time)),
            new("Sitzung", process.SessionId is { } session ? $"{session}" : "unbekannt"),
            new("Erhöht", Format.Elevated(process.IsElevated)),
            new("SHA-256", process.Inspection?.Sha256 is { } hash ? Format.Text(hash) : "nicht bekannt"),
            new("Signatur", Format.Signature(process.Inspection?.SignatureStatus)
                + (process.Inspection?.Signer is { } signer ? $", {Format.Text(signer)}" : "")),
            new("Prüfvermerk", Note(process.Inspection)),
        ];
        if (process.EndedUtc is { } ended)
        {
            facts.Add(new("Beendet", Format.Time(ended, time)));
        }

        return new ProcessDetail(
            $"{Format.Program(process.ImagePath)} (PID {process.Key.ProcessId})",
            facts,
            [.. response.Connections.Select(connection => Connection(connection, time))],
            [.. response.DnsQueries.Select(query => new DnsRow(
                Format.Time(query.MinuteUtc, time), Format.Text(query.Name),
                query.Status == 0 ? Format.Text(query.Results) : $"ohne Ergebnis ({query.Status})",
                Format.Number(query.Count), Format.Quality(query.Attribution)))],
            [.. response.Files.Select(file => Access(file.Key, Category(file.Category), Actions(file.Counters), time))],
            [.. response.Registry.Select(entry => Access(entry.Key, Category(entry.Category), Actions(entry.Counters), time))],
            response.IsTruncated);
    }

    private static string Note(Core.Processes.FileInspection? inspection)
    {
        if (inspection is null)
        {
            return "nicht geprüft";
        }

        var confirmed = inspection.ImageConfirmed
            ? "Die geprüfte Datei gehört nachweislich zum Prozess."
            : "Nicht bestätigt, dass die geprüfte Datei die des Prozesses ist.";
        return inspection.Note is { } note ? $"{Format.Text(note)} {confirmed}" : confirmed;
    }

    private static ConnectionRow Connection(NetworkConnection connection, TimeProvider time)
    {
        var address = Format.Text(connection.RemoteAddress);
        var endpoint = address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address;
        var direction = connection.Direction switch
        {
            ConnectionDirection.Outbound => " ausgehend",
            ConnectionDirection.Inbound => " eingehend",
            _ => "",
        };
        return new ConnectionRow(
            Format.Time(connection.FirstUtc, time),
            $"{(connection.Protocol == NetworkProtocol.Tcp ? "TCP" : "UDP")}{direction}{(connection.Failed ? ", fehlgeschlagen" : "")}",
            $"{endpoint}:{connection.RemotePort}",
            // Aus DNS-Antworten abgeleitet.
            Format.Text(connection.HostName),
            $"{DisplayText.Bytes(connection.BytesSent)} gesendet, {DisplayText.Bytes(connection.BytesReceived)} empfangen",
            Format.Quality(connection.Attribution));
    }

    private static AccessRow Access(ActivityKey key, string category, string actions, TimeProvider time)
    {
        var target = key.IsSummary ? $"{Summarized}: {category}" : Format.Text(key.Path);
        if (!key.IsSummary && key.NewPath.Length > 0)
        {
            target += $" → {Format.Text(key.NewPath)}";
        }

        if (!key.IsSummary && key.ValueName.Length > 0)
        {
            target += $" (Wert „{Format.Text(key.ValueName)}“)";
        }

        return new AccessRow(Format.Time(key.MinuteUtc, time), target, actions, Format.Quality(key.Attribution));
    }

    private static string Category(FileCategory category) => category switch
    {
        FileCategory.UserDirectory => "Benutzerordner",
        FileCategory.Configuration => "Konfiguration",
        FileCategory.Archive => "Archive",
        FileCategory.Image => "Bilder",
        FileCategory.Document => "Dokumente",
        FileCategory.Pdf => "PDF-Dateien",
        FileCategory.KnowledgeBase => "Notizsammlung",
        FileCategory.BrowserProfile => "Browserprofil",
        FileCategory.Credential => "Zugangsdaten",
        _ => "sonstige Dateien",
    };

    private static string Category(RegistryCategory category) => category switch
    {
        RegistryCategory.Autostart => "Autostart",
        RegistryCategory.Service => "Dienste",
        RegistryCategory.ScheduledTask => "geplante Aufgaben",
        RegistryCategory.Defender => "Defender",
        RegistryCategory.Firewall => "Firewall",
        RegistryCategory.SecurityPolicy => "Sicherheitsrichtlinien",
        _ => "sonstige Schlüssel",
    };

    private static string Actions(FileCounters counters) => Join(
        ("erstellt", counters.Creates),
        ("überschrieben", counters.Overwrites),
        ("geschrieben", counters.Writes),
        ("umbenannt", counters.Renames),
        ("gelöscht", counters.Deletes),
        ("Attribute geändert", counters.AttributeChanges),
        ("Lesen angefordert", counters.Reads),
        ("geöffnet", counters.Opens),
        ("Zugriff verweigert", counters.Denied),
        ("fehlgeschlagen", counters.Failed),
        ("nicht gefunden", counters.NotFound));

    private static string Actions(RegistryCounters counters) => Join(
        ("Schlüssel erstellt", counters.Creates),
        ("Schlüssel gelöscht", counters.Deletes),
        ("Wert gesetzt", counters.SetValues),
        ("Wert gelöscht", counters.DeleteValues),
        ("Wert gelesen", counters.ReadValues),
        ("Schlüssel geöffnet", counters.Opens),
        ("Zugriff verweigert", counters.Denied),
        ("fehlgeschlagen", counters.Failed),
        ("nicht gefunden", counters.NotFound));

    private static string Join(params (string Name, long Count)[] actions) =>
        string.Join(", ", actions.Where(action => action.Count > 0).Select(action => $"{action.Name} {Format.Number(action.Count)}×"));
}
