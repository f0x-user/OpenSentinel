using OpenSentinel.Core.Activity;
using OpenSentinel.FileSystem;

namespace OpenSentinel.UnitTests;

public class FileClassifierTests
{
    [Theory]
    [InlineData(@"C:\Users\a\db.KDBX", FileCategory.Credential)]
    [InlineData(@"C:\x\server.key", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\.ssh\id_ed25519", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\.ssh\id_rsa.pub", FileCategory.UserDirectory)]
    [InlineData(@"C:\Users\a\.aws\credentials", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\x.aws\credentials", FileCategory.UserDirectory)]
    [InlineData(@"D:\app\.env", FileCategory.Credential)]
    [InlineData(@"C:\Windows\System32\config\SAM", FileCategory.Credential)]
    [InlineData(@"C:\Windows\System32\config\SAM::$DATA", FileCategory.Credential)]
    [InlineData(@"C:\Windows\System32\config\SAM. ", FileCategory.Credential)]
    [InlineData(@"C:\Windows\System32\config::$INDEX_ALLOCATION\SAM", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\.aws:$I30:$INDEX_ALLOCATION\credentials", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\Login Data::$DATA", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\db.kdbx::$DATA", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\bericht.pdf:Zone.Identifier", FileCategory.Pdf)]
    [InlineData(@"C:\Windows\System32\config\SOFTWARE", FileCategory.Other)]
    [InlineData(@"C:\Users\a\AppData\Roaming\Microsoft\Protect\S-1-5-21\x", FileCategory.Credential)]
    [InlineData(@"D:\app\.env.local", FileCategory.Credential)]
    [InlineData(@"D:\app\.environment", FileCategory.Other)]
    [InlineData(@"C:\Users\a\AppData\Local\Microsoft\Vault\x", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data", FileCategory.Credential)]
    [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\History", FileCategory.BrowserProfile)]
    [InlineData(@"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Default\x.pdf", FileCategory.BrowserProfile)]
    [InlineData(@"C:\Users\a\AppData\Local\BraveSoftware\Brave-Browser\User Data\x", FileCategory.BrowserProfile)]
    [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\p\places.sqlite", FileCategory.BrowserProfile)]
    [InlineData(@"C:\Users\a\b.pdf", FileCategory.Pdf)]
    [InlineData(@"D:\b.docx", FileCategory.Document)]
    [InlineData(@"D:\b.JPG", FileCategory.Image)]
    [InlineData(@"D:\b.tar.gz", FileCategory.Archive)]
    [InlineData(@"D:\b.json", FileCategory.Configuration)]
    [InlineData(@"C:\Users\a\b.bin", FileCategory.UserDirectory)]
    [InlineData(@"C:\Windows\b.dll", FileCategory.Other)]
    [InlineData(@"D:\Users.bin", FileCategory.Other)]
    [InlineData("", FileCategory.Other)]
    public void Path_is_classified(string path, FileCategory expected) =>
        Assert.Equal(expected, new FileClassifier().Classify(path));

    [Fact]
    public void Vault_is_learned_from_its_settings_folder()
    {
        var classifier = new FileClassifier();
        Assert.Equal(FileCategory.Document, classifier.Classify(@"D:\Wissen\a\n.md"));

        classifier.Classify(@"D:\Wissen\.obsidian\app.json");

        Assert.Equal(FileCategory.KnowledgeBase, classifier.Classify(@"D:\wissen\a\n.md"));
        Assert.Equal(FileCategory.Document, classifier.Classify(@"D:\Wissen2\n.md"));
        Assert.Equal(FileCategory.Credential, classifier.Classify(@"D:\Wissen\key.pem"));
    }

    [Fact]
    public void Number_of_learned_vaults_is_limited()
    {
        var classifier = new FileClassifier(maxVaults: 1);
        classifier.Classify(@"D:\a\.obsidian\x");
        classifier.Classify(@"D:\b\.obsidian\x");

        Assert.Equal(FileCategory.Other, classifier.Classify(@"D:\b\c.bin"));
    }
}
