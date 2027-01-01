<#
.SYNOPSIS
Prüft Installation, Update, Reparatur, Abbruch und Deinstallation auf einem Rechner ohne OpenSentinel.
.DESCRIPTION
Braucht Administratorrechte und verändert das System: nur in der CI, in der Windows Sandbox oder in einer VM verwenden.
Ist OpenSentinel schon installiert oder liegen Daten vor, bricht das Skript ab, ohne etwas zu ändern.
.PARAMETER Setup
Der Installer.
.PARAMETER Update
Derselbe Installer mit höherer Versionsnummer.
.PARAMETER Logs
Ordner für die Protokolle des Installers.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Setup,
    [Parameter(Mandatory)] [string] $Update,
    [string] $Logs = (Join-Path $env:TEMP 'OpenSentinel-Installer')
)

$ErrorActionPreference = 'Stop'
$app = Join-Path $env:ProgramFiles 'OpenSentinel'
$service = Join-Path $app 'Service\OpenSentinel.Service.exe'
$config = Join-Path $app 'Service\opensentinel.json'
$interface = Join-Path $app 'UI\OpenSentinel.UI.exe'
$data = Join-Path $env:ProgramData 'OpenSentinel'
$database = Join-Path $data 'opensentinel.db'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'OpenSentinel.lnk'
$eventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\OpenSentinel'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6B0F2C1E-6C0B-4B0B-9C57-2F7C1D6E4A90}_is1'
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$sessions = 'Core', 'System', 'Volume', 'Registry', 'Network', 'Modules', 'Wmi' | ForEach-Object { "OpenSentinel-$_" }
$script:failures = 0

function Test-That([string] $Name, [scriptblock] $Condition) {
    try { $passed = [bool](& $Condition); $detail = '' } catch { $passed = $false; $detail = " ($($_.Exception.Message))" }
    if (-not $passed) { $script:failures++ }
    Write-Host ('{0}  {1}{2}' -f $(if ($passed) { 'OK    ' } else { 'FEHLER' }), $Name, $detail)
}

function Wait-Until([scriptblock] $Condition, [int] $Seconds = 30) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Invoke-Setup([string] $File, [string] $Log, [string[]] $Arguments = @()) {
    $all = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$(Join-Path $Logs "$Log.log")`"") + $Arguments
    $started = Get-Date
    $process = Start-Process $File -ArgumentList $all -Wait -PassThru
    Write-Host ('--- {0}: Code {1}, {2:n0} s' -f $Log, $process.ExitCode, ((Get-Date) - $started).TotalSeconds)
    return $process.ExitCode
}

function Invoke-Uninstall([string] $Log, [string[]] $Arguments = @()) {
    $code = Invoke-Setup (Join-Path $app 'unins000.exe') $Log $Arguments
    # Das Programm startet eine Kopie von sich und endet etwas früher als diese.
    Wait-Until { -not (Test-Path (Join-Path $app 'unins000.exe')) } | Out-Null
    return $code
}

function Get-Sessions { @(logman query -ets | Select-String '^(OpenSentinel-\w+)' | ForEach-Object { $_.Matches[0].Groups[1].Value }) }
function Get-ServiceInfo { Get-CimInstance Win32_Service -Filter "Name='OpenSentinel'" }
function Get-InstalledVersion { (Get-ItemProperty $uninstallKey).DisplayVersion }

function Test-Running([string] $When) {
    Test-That "$When`: Dienst läuft" { Wait-Until { (Get-ServiceInfo).State -eq 'Running' } }
    Test-That "$When`: alle ETW-Sitzungen laufen" { Wait-Until { $active = @(Get-Sessions); -not ($sessions | Where-Object { $_ -notin $active }) } 60 }
    Test-That "$When`: Datenbank vorhanden" { Wait-Until { Test-Path $database } }
}

# Was nach jeder Deinstallation weg sein muss.
function Test-Removed([string] $When) {
    Test-That "$When`: kein Dienst" { Wait-Until { -not (Get-ServiceInfo) } }
    Test-That "$When`: keine ETW-Sitzungen" { -not (Get-Sessions) }
    Test-That "$When`: keine Prozesse" { -not (Get-Process 'OpenSentinel*' | Where-Object Path -Like "$app\*") }
    Test-That "$When`: keine Ereignisquelle" { -not (Test-Path $eventSource) }
    Test-That "$When`: kein Autostart" { -not (Get-ItemProperty $run).OpenSentinel }
    Test-That "$When`: keine Verknüpfung" { -not (Test-Path $shortcut) }
    Test-That "$When`: kein Eintrag in der Programmliste" { -not (Test-Path $uninstallKey) }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Das Skript braucht Administratorrechte.'
}
foreach ($existing in $app, $data, $uninstallKey, $eventSource) {
    if (Test-Path $existing) { throw "'$existing' ist schon vorhanden. Das Skript läuft nur auf einem Rechner ohne OpenSentinel." }
}
if (Get-ServiceInfo) { throw 'Der Dienst OpenSentinel ist schon vorhanden.' }
New-Item -ItemType Directory -Force $Logs | Out-Null
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# --- Neuinstallation
Test-That 'Anderer Ordner wird abgelehnt' { (Invoke-Setup $Setup 'anderer-ordner' '/DIR=C:\OpenSentinel') -ne 0 -and -not (Test-Path 'C:\OpenSentinel') }
Test-That 'Neuinstallation' { (Invoke-Setup $Setup 'neu' '/TASKS=autostart') -eq 0 }
Test-Running 'Neu'
$info = Get-ServiceInfo
Test-That 'Dienst: automatisch, LocalSystem, Pfad in Anführungszeichen' {
    $info.StartMode -eq 'Auto' -and $info.StartName -eq 'LocalSystem' -and $info.PathName -eq "`"$service`""
}
Test-That 'Zugang für das angemeldete Konto' { (Get-Content $config -Raw | ConvertFrom-Json).OpenSentinel.Interface.AllowedUserSid -eq $user }
Test-That 'Autostart eingetragen' { (Get-ItemProperty $run).OpenSentinel -eq "`"$interface`" --tray" }
Test-That 'Verknüpfung vorhanden' { Test-Path $shortcut }
Test-That 'Lizenzhinweise vorhanden' { (Get-ChildItem "$app\licenses").Count -ge 10 -and (Test-Path "$app\LICENSE.txt") }
Test-That 'Keine Datei für normale Benutzer änderbar' {
    $write = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership, WriteAttributes'
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $weak = foreach ($item in @(Get-Item $app) + @(Get-ChildItem $app -Recurse)) {
        $acl = $item.GetAccessControl('Access, Owner')
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { $item.FullName }
        $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and ($_.FileSystemRights -band $write) } |
            ForEach-Object { $item.FullName }
    }
    if ($weak) { throw ($weak | Select-Object -First 3) }
    $true
}
Test-That 'Ereignisse lesbar im Protokoll' {
    Wait-Until { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'OpenSentinel'; Id = 1000 } -ErrorAction SilentlyContinue | Where-Object Message -Match 'OpenSentinel \S+ gestartet' }
}
Test-That 'Kein Überwachungsfehler im Protokoll' {
    $errors = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'OpenSentinel'; Level = 1, 2 } -ErrorAction SilentlyContinue
    if ($errors) { throw $errors[0].Message }
    $true
}
Test-That 'Keine Netzwerkendpunkte' {
    $id = (Get-ServiceInfo).ProcessId
    -not (Get-NetTCPConnection -OwningProcess $id -ErrorAction SilentlyContinue) -and -not (Get-NetUDPEndpoint -OwningProcess $id -ErrorAction SilentlyContinue)
}
Test-That 'Export' { & $service export --output (Join-Path $Logs 'export.zip') | Out-Null; $LASTEXITCODE -eq 0 }

# --- Nur für Administratoren: ohne eingetragenes Konto kein Zugang, die Befehle gehen weiter
function Test-Pipe { [bool]([IO.Directory]::GetFiles('\\.\pipe\') -like '*Administrators\OpenSentinel') }
$entered = [IO.File]::ReadAllText($config)
Test-That 'Zugang für die Oberfläche offen' { Wait-Until { Test-Pipe } }
[IO.File]::WriteAllText($config, $entered.Replace($user, ''))
Restart-Service OpenSentinel
Test-Running 'Ohne Konto'
Test-That 'Ohne Konto: kein Zugang für die Oberfläche' { -not (Test-Pipe) }
Test-That 'Ohne Konto: Befehl alerts' { & $service alerts | Out-Null; $LASTEXITCODE -eq 0 }
Test-That 'Ohne Konto: Befehl export' { & $service export --output (Join-Path $Logs 'ohne-konto.zip') | Out-Null; $LASTEXITCODE -eq 0 }
[IO.File]::WriteAllText($config, $entered)
Restart-Service OpenSentinel

# --- Absturz
$before = (Get-ServiceInfo).ProcessId
Stop-Process -Id $before -Force
Test-That 'Nach einem Absturz startet Windows den Dienst neu' { Wait-Until { $now = Get-ServiceInfo; $now.State -eq 'Running' -and $now.ProcessId -ne $before } }
Test-Running 'Nach Absturz'

# --- Update mit laufender Oberfläche und geänderten Einstellungen
$text = [IO.File]::ReadAllText($config).Replace('"MaxTotalSizeMB": 1024', '"MaxTotalSizeMB": 2048 /* eigener Wert */')
[IO.File]::WriteAllText($config, $text)
Remove-ItemProperty $run -Name OpenSentinel
$created = (Get-Item $database).CreationTimeUtc
Start-Process $interface -ArgumentList '--tray'
Test-That 'Oberfläche startet' { Wait-Until { Get-Process OpenSentinel.UI -ErrorAction SilentlyContinue } }
Set-Content (Join-Path $app 'UI\alt.dll') 'Rest einer alten Version'
Test-That 'Update' { (Invoke-Setup $Update 'update') -eq 0 }
Test-Running 'Update'
Test-That 'Update: neue Version bei Dienst und Oberfläche' {
    $version = Get-InstalledVersion
    $version -ne (Get-Item $Setup).VersionInfo.ProductVersion.Trim() -and
        (Get-Item $service).VersionInfo.FileVersion -eq "$version.0" -and (Get-Item $interface).VersionInfo.FileVersion -eq "$version.0"
}
Test-That 'Update: Einstellungen unverändert' { [IO.File]::ReadAllText($config) -ceq $text }
Test-That 'Update: Datenbank erhalten' { (Get-Item $database).CreationTimeUtc -eq $created -and -not (Get-ChildItem $data 'damaged-*') }
Test-That 'Update: ausgeschalteter Autostart bleibt aus' { -not (Get-ItemProperty $run).OpenSentinel }
Test-That 'Update: keine alten Dateien' { -not (Test-Path (Join-Path $app 'UI\alt.dll')) }
Test-That 'Ältere Version wird abgelehnt' { (Invoke-Setup $Setup 'aelter') -ne 0 -and (Get-ServiceInfo).State -eq 'Running' }

# --- Abbruch mittendrin, danach Reparatur
$installing = Start-Process $Update -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', "/LOG=`"$Logs\abbruch.log`"" -PassThru
Test-That 'Abbruch: mitten im Kopieren beendet' {
    $reached = Wait-Until { -not (Test-Path $interface) -and (Test-Path "$app\Service\coreclr.dll") } 60
    Get-Process | Where-Object { $_.Id -eq $installing.Id -or $_.ProcessName -like 'OpenSentinel-*-setup*' } | Stop-Process -Force
    $reached -and -not (Test-Path $interface)
}
Invoke-Expression 'sc.exe delete OpenSentinel' | Out-Null
Test-That 'Reparatur' { (Invoke-Setup $Update 'reparatur') -eq 0 }
Test-Running 'Reparatur'
Test-That 'Reparatur: Einstellungen und Daten erhalten' { [IO.File]::ReadAllText($config) -ceq $text -and (Get-Item $database).CreationTimeUtc -eq $created }

# --- Deinstallation mit behaltenen Daten, bei verwaisten Sitzungen und laufender Oberfläche
Start-Process $interface -ArgumentList '--tray'
Wait-Until { Get-Process OpenSentinel.UI -ErrorAction SilentlyContinue } | Out-Null
& sc.exe failure OpenSentinel reset= 0 actions= '""' | Out-Null
Stop-Process -Id (Get-ServiceInfo).ProcessId -Force
Test-That 'Vorbereitung: verwaiste ETW-Sitzungen' { (Get-Sessions).Count -gt 0 }
Test-That 'Deinstallation, Daten behalten' { (Invoke-Uninstall 'entfernen-behalten') -eq 0 }
Test-Removed 'Daten behalten'
Test-That 'Daten behalten: nur Einstellungen und Daten übrig' {
    $other = (Get-ChildItem $app -Recurse -File).FullName | Where-Object { $_ -ne $config }
    if ($other) { throw ($other -join '; ') }
    (Test-Path $config) -and (Test-Path $database)
}

# --- Neuinstallation über die behaltenen Daten, dann alles löschen
# Ein geleertes Konto trägt der Installer wieder ein.
[IO.File]::WriteAllText($config, $text.Replace($user, ''))
Test-That 'Erneute Installation' { (Invoke-Setup $Update 'erneut' '/TASKS=autostart') -eq 0 }
Test-Running 'Erneut'
Test-That 'Erneut: Einstellungen und Daten übernommen' { [IO.File]::ReadAllText($config) -ceq $text -and (Get-Item $database).CreationTimeUtc -eq $created }
$settings = Join-Path $env:LOCALAPPDATA 'OpenSentinel'
New-Item -ItemType Directory -Force $settings | Out-Null
Set-Content (Join-Path $settings 'ui.json') '{}'
Test-That 'Deinstallation mit Daten' { (Invoke-Uninstall 'entfernen-alles' '/DELETEDATA=1') -eq 0 }
Test-Removed 'Alles entfernt'
foreach ($path in $app, $data, $settings) {
    Test-That "Alles entfernt: $path" {
        if (Test-Path $path) { throw "übrig: $((Get-ChildItem $path -Recurse).FullName -join '; ')" }
        $true
    }
}
Test-That 'Alles entfernt: keine Reste in der Registry' {
    $found = foreach ($root in 'HKLM\SOFTWARE', 'HKLM\SYSTEM\CurrentControlSet\Services', 'HKCU\Software') {
        # Was Windows selbst über jedes je gestartete Programm und jede Anwendungskennung festhält, zählt nicht dazu.
        & reg.exe query $root /s /f OpenSentinel /k 2>$null | Select-String '^HKEY' | Where-Object { $_ -notmatch 'AppCompat|\\Explorer\\|\\Notifications\\|\\bam\\|\\TileProperties\\' }
    }
    if ($found) { throw ($found -join '; ') }
    $true
}

Write-Host "$script:failures Fehler"
exit [int]($script:failures -gt 0)
