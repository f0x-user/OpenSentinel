using OpenSentinel.Core.Activity;

namespace OpenSentinel.FileSystem;

/// <summary>
/// Ordnet einen Pfad einer Kategorie zu. Obsidian-Vaults werden daran erkannt, dass darunter je ein Pfad
/// mit <c>\.obsidian\</c> gesehen wurde. Nicht threadsicher.
/// </summary>
public sealed class FileClassifier(int maxVaults = 1000)
{
    private const StringComparison Ignore = StringComparison.OrdinalIgnoreCase;
    private const string VaultMarker = @"\.obsidian\";

    private static readonly string[] CredentialExtensions = [".kdbx", ".kdb", ".pem", ".key", ".pfx", ".p12", ".ppk"];
    private static readonly string[] CredentialNames =
        ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "Login Data", "Login Data For Account", "Cookies", "key4.db", "logins.json", ".env"];
    private static readonly string[] CredentialFolders = [@"\Microsoft\Credentials\", @"\Microsoft\Vault\", @"\Microsoft\Protect\"];
    // Kennwort- und Schlüsselspeicher von Windows selbst.
    private static readonly string[] CredentialHives = [@"\System32\config\SAM", @"\System32\config\SECURITY", @"\NTDS\ntds.dit"];
    private static readonly string[] BrowserFolders =
    [
        @"\Google\Chrome\User Data\",
        @"\Microsoft\Edge\User Data\",
        @"\BraveSoftware\Brave-Browser\User Data\",
        @"\Mozilla\Firefox\Profiles\",
    ];

    private static readonly string[] Documents =
        [".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".txt", ".md", ".csv"];
    private static readonly string[] Images = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".svg"];
    private static readonly string[] Archives = [".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso"];
    private static readonly string[] Configurations = [".config", ".ini", ".conf", ".cfg", ".toml", ".yaml", ".yml", ".json", ".xml"];

    private readonly HashSet<string> _vaults = new(StringComparer.OrdinalIgnoreCase);

    public FileCategory Classify(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        path = WithoutStreams(path);
        if (path.Length == 0)
        {
            return FileCategory.Other;
        }

        var marker = path.IndexOf(VaultMarker, Ignore);
        if (marker > 0 && _vaults.Count < maxVaults)
        {
            _vaults.Add(path[..marker]);
        }

        var name = path.AsSpan(path.LastIndexOf('\\') + 1).ToString();
        var extension = Path.GetExtension(name);

        if (IsCredential(path, name, extension))
        {
            return FileCategory.Credential;
        }

        if (BrowserFolders.Any(folder => path.Contains(folder, Ignore)))
        {
            return FileCategory.BrowserProfile;
        }

        if (IsInVault(path))
        {
            return FileCategory.KnowledgeBase;
        }

        if (extension.Equals(".pdf", Ignore))
        {
            return FileCategory.Pdf;
        }

        if (Is(Documents, extension))
        {
            return FileCategory.Document;
        }

        if (Is(Images, extension))
        {
            return FileCategory.Image;
        }

        if (Is(Archives, extension))
        {
            return FileCategory.Archive;
        }

        if (Is(Configurations, extension))
        {
            return FileCategory.Configuration;
        }

        // „X:\Users\…“
        return path.Length > 2 && path.AsSpan(2).StartsWith(@"\Users\", Ignore) ? FileCategory.UserDirectory : FileCategory.Other;
    }

    // „SAM::$DATA“, „SAM.“ und „config::$INDEX_ALLOCATION\SAM“ öffnen dieselbe Datei wie ohne die Zusätze.
    private static string WithoutStreams(string path)
    {
        var parts = path.Split('\\');
        for (var i = 0; i < parts.Length; i++)
        {
            var stream = parts[i].IndexOf(':');
            // Der Doppelpunkt des Laufwerks bleibt.
            if (stream >= 0 && !(i == 0 && stream == 1))
            {
                parts[i] = parts[i][..stream];
            }

            parts[i] = parts[i].TrimEnd('.', ' ');
        }

        return string.Join('\\', parts);
    }

    private static bool Is(string[] values, string value) => values.Contains(value, StringComparer.OrdinalIgnoreCase);

    private static bool IsCredential(string path, string name, string extension) =>
        Is(CredentialExtensions, extension)
        || Is(CredentialNames, name)
        || name.StartsWith(".env.", Ignore)
        || path.EndsWith(@"\.aws\credentials", Ignore)
        || CredentialHives.Any(hive => path.EndsWith(hive, Ignore))
        || CredentialFolders.Any(folder => path.Contains(folder, Ignore));

    private bool IsInVault(string path)
    {
        if (_vaults.Count == 0)
        {
            return false;
        }

        for (var end = path.LastIndexOf('\\'); end > 0; end = path.LastIndexOf('\\', end - 1))
        {
            if (_vaults.Contains(path[..end]))
            {
                return true;
            }
        }

        return false;
    }
}
