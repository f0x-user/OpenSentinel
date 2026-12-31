using OpenSentinel.Analysis;
using OpenSentinel.Core.Processes;

namespace OpenSentinel.UnitTests;

public class ProgramClassifierTests
{
    private static ProgramRole Classify(string path, SignatureStatus? status, bool confirmed = true, string hash = "H") =>
        ProgramClassifier.Classify(
            Scenario.Info(1, path, Sig.Pending) with
            {
                Inspection = status is { } s ? new FileInspection(hash, s, null, null, confirmed) : null,
            },
            Scenario.Settings);

    [Theory]
    [InlineData(@"C:\Windows\System32\cmd.exe", SignatureStatus.Valid, ProgramRole.Tool)]
    [InlineData(@"D:\apps\python.exe", SignatureStatus.Valid, ProgramRole.Tool)]
    [InlineData(@"D:\apps\python.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Windows\explorer.exe", SignatureStatus.NotChecked, ProgramRole.Protected)]
    [InlineData(@"c:\program files (x86)\x\a.exe", SignatureStatus.NotSigned, ProgramRole.Protected)]
    [InlineData(@"C:\Windows\explorer.exe", SignatureStatus.Invalid, ProgramRole.Unknown)]
    [InlineData(@"C:\Windows\Temp\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Windows\System32\Tasks\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Windows\System32\spool\drivers\color\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\WindowsOld\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\PROGRA~1\x\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Program Files\x\ABCDEF~1\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"\Device\HarddiskVolume3\Windows\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"D:\a.exe", SignatureStatus.Valid, ProgramRole.Trusted)]
    [InlineData(@"D:\a.exe", SignatureStatus.Invalid, ProgramRole.Unfamiliar)]
    [InlineData(@"D:\a.exe", SignatureStatus.Error, ProgramRole.Unfamiliar)]
    public void Ordnet_nach_Ort_Name_und_Signatur_ein(string path, SignatureStatus status, ProgramRole expected) =>
        Assert.Equal(expected, Classify(path, status));

    [Theory]
    [InlineData(@"C:\Windows\System32\a.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Windows\System32\cmd.exe", SignatureStatus.NotSigned, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Windows\System32\cmd.exe", SignatureStatus.Invalid, ProgramRole.Unknown)]
    [InlineData(@"C:\Windows\System32\cmd.exe", SignatureStatus.Error, ProgramRole.Tool)]
    [InlineData(@"C:\Windows\System32\a.exe", SignatureStatus.Valid, ProgramRole.Protected)]
    [InlineData(@"C:\Windows\Temp\a.exe", SignatureStatus.Valid, ProgramRole.Trusted)]
    [InlineData(@"C:\Windows\Temp\a.exe", SignatureStatus.Error, ProgramRole.Unfamiliar)]
    [InlineData(@"C:\Program Files\x\a.exe", SignatureStatus.NotSigned, ProgramRole.Protected)]
    public void Unter_Windows_entscheidet_die_Signatur(string path, SignatureStatus status, ProgramRole expected) =>
        Assert.Equal(expected, Classify(path, status));

    [Theory]
    [InlineData(@"Temp")]
    [InlineData(@"Tasks")]
    [InlineData(@"Tracing")]
    [InlineData(@"System32\spool\drivers\color")]
    [InlineData(@"SysWOW64\spool\drivers\color")]
    [InlineData(@"System32\spool\PRINTERS")]
    [InlineData(@"System32\spool\SERVERS")]
    [InlineData(@"System32\Tasks")]
    [InlineData(@"SysWOW64\Tasks")]
    [InlineData(@"System32\FxsTmp")]
    [InlineData(@"SysWOW64\FxsTmp")]
    [InlineData(@"System32\Com\dmp")]
    [InlineData(@"SysWOW64\Com\dmp")]
    [InlineData(@"debug\WIA")]
    [InlineData(@"Registration\CRMLog")]
    [InlineData(@"System32\Microsoft\Crypto\RSA\MachineKeys")]
    public void Ungeprueft_ist_in_beschreibbaren_Ordnern_nicht_geschuetzt(string folder)
    {
        Assert.Equal(ProgramRole.Unknown, Classify($@"C:\Windows\{folder}\a.exe", null));
        Assert.False(ProgramClassifier.IsProtectedLocation($@"C:\Windows\{folder}\a.dll", Scenario.Settings));
    }

    [Fact]
    public void Signiert_in_beschreibbarem_Windows_Ordner_braucht_eine_Bestaetigung() =>
        Assert.Equal(ProgramRole.Unknown, Classify(@"C:\Windows\Temp\a.exe", SignatureStatus.Valid, confirmed: false));

    [Fact]
    public void Ungeprueft_in_System32_ist_geschuetzt() =>
        Assert.Equal(ProgramRole.Protected, Classify(@"C:\Windows\System32\a.exe", null));

    [Fact]
    public void Ohne_Bestaetigung_oder_Pruefung_bleibt_es_offen()
    {
        Assert.Equal(ProgramRole.Unknown, Classify(@"D:\a.exe", SignatureStatus.Valid, confirmed: false));
        Assert.Equal(ProgramRole.Unknown, Classify(@"D:\a.exe", null));
        Assert.Equal(ProgramRole.Unknown, ProgramClassifier.Classify(null, Scenario.Settings));
    }

    [Fact]
    public void Freigegebener_Hash_gilt_nur_bestaetigt()
    {
        Assert.Equal(ProgramRole.Trusted, Classify(@"D:\a.exe", SignatureStatus.NotSigned, hash: "allowed"));
        Assert.Equal(ProgramRole.Unfamiliar, Classify(@"D:\a.exe", SignatureStatus.NotSigned, confirmed: false, hash: "allowed"));
    }

    [Theory]
    [InlineData("93.184.216.34", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("172.32.0.1", true)]
    [InlineData("192.168.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("100.128.0.1", true)]
    [InlineData("169.254.1.1", false)]
    [InlineData("224.0.0.251", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("ff02::fb", false)]
    [InlineData("::ffff:192.168.0.1", false)]
    [InlineData("::ffff:93.184.216.34", true)]
    [InlineData("febf::1", false)]
    [InlineData("fec0::1", true)]
    [InlineData("fe80::1%12", false)]
    [InlineData("127.1.2.3", false)]
    [InlineData("1.2.3", false)]
    [InlineData("1.2.3.4.5", false)]
    [InlineData("keine Adresse", false)]
    public void Unterscheidet_externe_Adressen(string address, bool external) =>
        Assert.Equal(external, NetworkScope.IsExternal(address));
}
