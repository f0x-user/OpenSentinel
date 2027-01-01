using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Messages;
using OpenSentinel.Core.Text;
using OpenSentinel.UI.Localization;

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
    /// <summary>Der Pfad unverändert, für den Export; ohne bekannten Pfad <see langword="null"/>.</summary>
    public string? ProgramPath { get; init; }

    public static ProcessDetail From(ProcessDetailsResponse response, TimeProvider time, Localizer text)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(text);
        var process = response.Process;
        var parent = process.ParentKey?.ProcessId ?? process.ParentProcessId;
        List<Fact> facts =
        [
            new(text["Processes.Path"], process.ImagePath is null ? text["Common.Unknown"] : Format.Text(process.ImagePath)),
            new(text["Processes.CommandLine"], process.CommandLine is null ? text["Common.NotKnown"] : Format.Text(process.CommandLine)),
            new(text["Processes.Parent"], parent is null
                ? text["Common.Unknown"]
                : text.Format("Processes.ParentValue", parent, Format.Quality(process.ParentAttribution, text))),
            new(text["Processes.Started"], Format.Time(process.Key.CreatedUtc, time, text)),
            new(text["Processes.Session"], process.SessionId is { } session ? $"{session}" : text["Common.Unknown"]),
            new(text["Processes.ColumnElevated"], Format.Elevated(process.IsElevated, text)),
            new("SHA-256", process.Inspection?.Sha256 is { } hash ? Format.Text(hash) : text["Common.NotKnown"]),
            new(text["Processes.ColumnSignature"], Format.Signature(process.Inspection?.SignatureStatus, text)
                + (process.Inspection?.Signer is { } signer ? $", {Format.Text(signer)}" : "")),
            new(text["Processes.Note"], Note(process.Inspection, text)),
        ];
        if (process.EndedUtc is { } ended)
        {
            facts.Add(new(text["Processes.Ended"], Format.Time(ended, time, text)));
        }

        return new ProcessDetail(
            DisplayText.ProgramWithPid(
                string.IsNullOrEmpty(process.ImagePath) ? null : Format.Program(process.ImagePath, text), process.Key.ProcessId, text.Culture),
            facts,
            [.. response.Connections.Select(connection => Connection(connection, time, text))],
            [.. response.DnsQueries.Select(query => new DnsRow(
                Format.Time(query.MinuteUtc, time, text), Format.Text(query.Name),
                query.Status == 0 ? Format.Text(query.Results) : text.Format("Processes.NoResult", query.Status),
                Format.Number(query.Count, text), Format.Quality(query.Attribution, text)))],
            [.. response.Files.Select(file => Access(file.Key, Category(file.Category, text), Actions(file.Counters, text), time, text))],
            [.. response.Registry.Select(entry => Access(entry.Key, Category(entry.Category, text), Actions(entry.Counters, text), time, text))],
            response.IsTruncated)
        {
            ProgramPath = process.ImagePath,
        };
    }

    private static string Note(Core.Processes.FileInspection? inspection, Localizer text)
    {
        if (inspection is null)
        {
            return text["Processes.NotChecked"];
        }

        var confirmed = text[inspection.ImageConfirmed ? "Processes.Confirmed" : "Processes.NotConfirmed"];
        return inspection.Note is { } note ? $"{text.Render(note)} {confirmed}" : confirmed;
    }

    private static ConnectionRow Connection(NetworkConnection connection, TimeProvider time, Localizer text)
    {
        var address = Format.Text(connection.RemoteAddress);
        var endpoint = address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address;
        var protocol = connection.Protocol == NetworkProtocol.Tcp ? "TCP" : "UDP";
        protocol = connection.Direction switch
        {
            ConnectionDirection.Outbound => Texts.Format(text.Culture, "timeline.outbound", protocol),
            ConnectionDirection.Inbound => Texts.Format(text.Culture, "timeline.inbound", protocol),
            _ => protocol,
        };
        return new ConnectionRow(
            Format.Time(connection.FirstUtc, time, text),
            connection.Failed ? $"{protocol}, {text["action.failed"]}" : protocol,
            $"{endpoint}:{connection.RemotePort}",
            // Aus DNS-Antworten abgeleitet.
            Format.Text(connection.HostName),
            text.Format("Processes.Traffic", Format.Bytes(connection.BytesSent, text), Format.Bytes(connection.BytesReceived, text)),
            Format.Quality(connection.Attribution, text));
    }

    private static AccessRow Access(ActivityKey key, string category, string actions, TimeProvider time, Localizer text)
    {
        var target = key.IsSummary ? text.Format("Processes.Summarized", category) : Format.Text(key.Path);
        if (!key.IsSummary && key.NewPath.Length > 0)
        {
            target += $" → {Format.Text(key.NewPath)}";
        }

        if (!key.IsSummary && key.ValueName.Length > 0)
        {
            target += $" {text.Format("Processes.Value", Format.Text(key.ValueName))}";
        }

        return new AccessRow(Format.Time(key.MinuteUtc, time, text), target, actions, Format.Quality(key.Attribution, text));
    }

    private static string Category(FileCategory category, Localizer text) => text[category switch
    {
        FileCategory.UserDirectory or FileCategory.Configuration or FileCategory.Archive or FileCategory.Image
            or FileCategory.Document or FileCategory.Pdf or FileCategory.KnowledgeBase or FileCategory.BrowserProfile
            or FileCategory.Credential => $"FileCategory.{category}",
        _ => "FileCategory.Other",
    }];

    private static string Category(RegistryCategory category, Localizer text) => text[category switch
    {
        RegistryCategory.Autostart or RegistryCategory.Service or RegistryCategory.ScheduledTask or RegistryCategory.Defender
            or RegistryCategory.Firewall or RegistryCategory.SecurityPolicy => $"RegistryCategory.{category}",
        _ => "RegistryCategory.Other",
    }];

    private static string Actions(FileCounters counters, Localizer text) => Join(
        text,
        ("action.created", counters.Creates),
        ("action.overwritten", counters.Overwrites),
        ("action.written", counters.Writes),
        ("action.renamed", counters.Renames),
        ("action.deleted", counters.Deletes),
        ("action.attributes", counters.AttributeChanges),
        ("action.readRequested", counters.Reads),
        ("action.opened", counters.Opens),
        ("action.denied", counters.Denied),
        ("action.failed", counters.Failed),
        ("action.notFound", counters.NotFound));

    private static string Actions(RegistryCounters counters, Localizer text) => Join(
        text,
        ("action.keyCreated", counters.Creates),
        ("action.keyDeleted", counters.Deletes),
        ("action.valueSet", counters.SetValues),
        ("action.valueDeleted", counters.DeleteValues),
        ("action.valueRead", counters.ReadValues),
        ("action.keyOpened", counters.Opens),
        ("action.denied", counters.Denied),
        ("action.failed", counters.Failed),
        ("action.notFound", counters.NotFound));

    private static string Join(Localizer text, params (string Key, long Count)[] actions) => string.Join(
        ", ", actions.Where(action => action.Count > 0).Select(action => $"{text[action.Key]} {Format.Number(action.Count, text)}×"));
}
