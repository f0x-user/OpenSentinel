using OpenSentinel.Core.Activity;
using OpenSentinel.RegistryMonitoring;

namespace OpenSentinel.UnitTests;

public class RegistryClassifierTests
{
    [Theory]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "x", RegistryCategory.Autostart)]
    [InlineData(@"HKU\S-1\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUNONCE", "", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "x", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices", "x", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "x", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", "x", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Running", "x", RegistryCategory.Other)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "shell", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Other", RegistryCategory.Other)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\x", "StubPath", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe", "Debugger", RegistryCategory.Autostart)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\Dienst", "ImagePath", RegistryCategory.Service)]
    [InlineData(@"HKLM\SYSTEM\CurrentControlSet\Services\Dienst\Parameters", "", RegistryCategory.Service)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services", "", RegistryCategory.Other)]
    [InlineData(@"HKLM\SYSTEM\ControlSet1\Services\Dienst", "", RegistryCategory.Other)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy", "", RegistryCategory.Firewall)]
    [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile", "", RegistryCategory.Firewall)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "x", RegistryCategory.Defender)]
    [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "x", RegistryCategory.Defender)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\a", "", RegistryCategory.ScheduledTask)]
    [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKLM\SYSTEM\ControlSet002\Control\Lsa", "x", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKLM\SYSTEM\ControlSet001\Control\SafeBoot\Minimal", "", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell", "", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKU\S-1\Software\Test", "Shell", RegistryCategory.Other)]
    public void Key_is_classified(string path, string value, RegistryCategory expected) =>
        Assert.Equal(expected, RegistryClassifier.Classify(path, value));
    [Theory]
    [InlineData(@"HKLM\SAM\SAM\Domains", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKLM\SECURITY\Policy\Secrets", RegistryCategory.SecurityPolicy)]
    [InlineData(@"HKLM\SOFTWARE\SAM\x", RegistryCategory.Other)]
    public void Windows_password_stores_are_watched(string path, RegistryCategory expected) =>
        Assert.Equal(expected, RegistryClassifier.Classify(path, ""));

}
