using OpenSentinel.Analysis;

namespace OpenSentinel.UnitTests;

[Collection(AllocationTests.Name)]
public class SystemDataClassifierTests
{
    [Theory]
    [InlineData(@"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0", SystemDataKind.Processor)]
    [InlineData(@"hklm\hardware\description\system\bios", SystemDataKind.Firmware)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Control\SystemInformation", SystemDataKind.Firmware)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum", SystemDataKind.Firmware)]
    [InlineData(@"HKLM\SYSTEM\ControlSet002\Services\TPM\WMI", SystemDataKind.Tpm)]
    [InlineData(@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Tpm", SystemDataKind.Tpm)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001", SystemDataKind.Users)]
    [InlineData(@"HKLM\SAM\SAM\Domains\Account\Users\000001F4", SystemDataKind.Users)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", SystemDataKind.Location)]
    [InlineData(@"HKU\S-1-5-21-1\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\x", SystemDataKind.Location)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{a}", SystemDataKind.Network)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{a}", SystemDataKind.Network)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Features", SystemDataKind.Security)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Control\BitLockerStatus", SystemDataKind.Security)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", SystemDataKind.VirtualMachine)]
    [InlineData(@"HKLM\SOFTWARE\VMware, Inc.\VMware Tools", SystemDataKind.VirtualMachine)]
    public void Gezielte_Schluessel(string path, SystemDataKind expected) =>
        Assert.Equal(expected, SystemDataClassifier.Registry(path, "x"));

    [Theory]
    [InlineData(@"HKLM\HARDWARE\DESCRIPTION\System")]
    [InlineData(@"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessorX")]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\TPMX")]
    [InlineData(@"HKLM\SYSTEM\ControlSetABC\Services\TPM")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-18")]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Cryptography")]
    [InlineData(@"HKU\S-1-5-21-1\HARDWARE\DESCRIPTION\System\BIOS")]
    [InlineData(@"?\SYSTEM\CurrentControlSet\Services\TPM")]
    [InlineData(@"HKLM\SOFTWARE\Hersteller\Microsoft\Tpm")]
    public void Andere_Schluessel(string path) => Assert.Null(SystemDataClassifier.Registry(path, "x"));

    [Fact]
    public void MachineGuid_nur_als_Wert_dieses_Schluessels()
    {
        const string Key = @"HKLM\SOFTWARE\Microsoft\Cryptography";

        Assert.Equal(SystemDataKind.OperatingSystem, SystemDataClassifier.Registry(Key, "machineguid"));
        Assert.Null(SystemDataClassifier.Registry(Key + @"\OID", "MachineGuid"));
    }

    [Theory]
    [InlineData(@"Start IWbemServices::ExecQuery - root\cimv2 : select * from Win32_Processor", "Win32_Processor")]
    [InlineData(@"Start IWbemServices::ExecQuery - root\cimv2 : SELECT Name FROM win32_bios", "Win32_BIOS")]
    [InlineData(@"IWbemServices::GetObject - root\cimv2 : Win32_Processor.DeviceID=""CPU0""", "Win32_Processor")]
    [InlineData(@"IWbemServices::CreateInstanceEnum - root\SecurityCenter2 : AntiVirusProduct", "AntiVirusProduct")]
    [InlineData(@"IWbemServices::ExecQuery - root\cimv2 : select * from CIM_Processor", "CIM_Processor")]
    [InlineData(@"IWbemServices::ExecQuery - root\cimv2 : associators of {Win32_BIOS.Name=1}", "Win32_BIOS")]
    public void Klassen_aus_dem_Abfragetext(string operation, string expected) =>
        Assert.Equal(expected, SystemDataClassifier.QueriedClass(operation));

    [Theory]
    [InlineData(@"IWbemServices::ExecQuery - root\cimv2 : select * from Win32_ProcessorX")]
    [InlineData(@"IWbemServices::ExecQuery - root\cimv2 : select * from Win32_Process where Name='Win32_Processor'")]
    [InlineData(@"IWbemServices::ExecQuery - root\cimv2 : select Win32_BIOS")]
    [InlineData(@"IWbemServices::ExecMethod - root\cimv2 : Win32_Processor::Reset")]
    [InlineData(@"IWbemServices::ExecQuery select * from Win32_Processor")]
    [InlineData("")]
    public void Andere_Abfragen(string operation) => Assert.Null(SystemDataClassifier.QueriedClass(operation));

    [Fact]
    public void Die_Zuordnung_von_Schluesseln_kostet_keine_Allokation()
    {
        const string Path = @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        SystemDataClassifier.Registry(Path, "x");
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 100_000; i++)
        {
            SystemDataClassifier.Registry(Path, "x");
        }

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1000);
    }

    [Fact]
    public void Auskunftsprogramme()
    {
        Assert.True(SystemDataClassifier.Tool("systeminfo", null).Count >= 4);
        Assert.Equal([SystemDataKind.Network], SystemDataClassifier.Tool("ipconfig", "ipconfig /all"));
        Assert.Equal([SystemDataKind.Users], SystemDataClassifier.Tool("net", "net user"));
        Assert.Equal([SystemDataKind.Users], SystemDataClassifier.Tool("net", @"""C:\Windows\System32\net.exe"" localgroup"));
        Assert.Empty(SystemDataClassifier.Tool("net", "net use z:"));
        Assert.Empty(SystemDataClassifier.Tool("net", null));
        Assert.Empty(SystemDataClassifier.Tool("notepad", null));
    }
}
