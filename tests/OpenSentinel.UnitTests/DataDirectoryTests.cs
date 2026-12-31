using System.Security.AccessControl;
using System.Security.Principal;
using OpenSentinel.Storage;

namespace OpenSentinel.UnitTests;

public sealed class DataDirectoryTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Folder_owned_by_a_user_is_rejected()
    {
        // Erhöht angelegte Ordner gehören den Administratoren, deshalb den Besitzer ausdrücklich setzen.
        var directory = Directory.CreateDirectory(_temp.File("fremd"));
        var security = new DirectorySecurity();
        security.SetOwner(WindowsIdentity.GetCurrent().User!);
        directory.SetAccessControl(security);

        var exception = Assert.Throws<StorageException>(() => DataDirectory.EnsureTrustedOwner(directory.FullName));

        Assert.Contains("gehört weder SYSTEM noch", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Folder_accessible_to_other_accounts_is_rejected()
    {
        var directory = Directory.CreateDirectory(_temp.File("offen"));
        var security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.Modify, AccessControlType.Allow));
        directory.SetAccessControl(security);

        var exception = Assert.Throws<StorageException>(() => DataDirectory.EnsureOnlyTrustedAccess(directory.FullName));

        Assert.Contains("weiteren Konten", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Configured_folder_is_created_without_elevation()
    {
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Gilt nur ohne Administratorrechte.");

        var path = DataDirectory.Prepare(_temp.File("daten"));

        Assert.True(Directory.Exists(path));
    }

    [Fact]
    public void Elevated_folder_allows_only_system_and_administrators()
    {
        Assert.SkipUnless(Environment.IsPrivilegedProcess, "Benötigt Administratorrechte.");

        var path = DataDirectory.Prepare(_temp.File("daten"));
        File.WriteAllText(Path.Combine(path, "a"), "a");
        // Der eigene Ordner wird beim nächsten Start wieder angenommen.
        DataDirectory.Prepare(path);

        var security = new DirectoryInfo(path).GetAccessControl();
        Assert.True(security.AreAccessRulesProtected);
        Assert.Equal(
            ["S-1-5-18", "S-1-5-32-544"],
            security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Select(rule => rule.IdentityReference.Value).Order(StringComparer.Ordinal));
        Assert.Equal("S-1-5-32-544", security.GetOwner(typeof(SecurityIdentifier))!.Value);
    }
}
