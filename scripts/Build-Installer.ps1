<#
.SYNOPSIS
Baut den Installer nach artifacts\installer, samt SHA-256-Prüfsumme. Läuft ohne Administratorrechte.
.PARAMETER Version
Abweichende Versionsnummer, etwa um ein Update zu testen. Sonst gilt die aus Directory.Build.props.
.PARAMETER Output
Zielordner.
#>
[CmdletBinding()]
param(
    [string] $Version,
    [string] $Output
)

$ErrorActionPreference = 'Stop'
# Ohne Fortschrittsanzeige lädt die Windows PowerShell deutlich schneller.
$ProgressPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot
$artifacts = Join-Path $root 'artifacts'
if (-not $Output) { $Output = Join-Path $artifacts 'installer' }

$innoVersion = '6.7.4'
$innoSha256 = 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'

function Invoke-Checked([string] $File, [string[]] $Arguments) {
    & $File @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$File endete mit Code $LASTEXITCODE." }
}

function Get-InnoCompiler {
    $folder = Join-Path $artifacts "tools\inno-$innoVersion"
    $compiler = Join-Path $folder 'ISCC.exe'
    if (Test-Path $compiler) { return $compiler }

    $download = Join-Path $artifacts "tools\innosetup-$innoVersion.exe"
    New-Item -ItemType Directory -Force (Split-Path $download) | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $tag = 'is-' + $innoVersion.Replace('.', '_')
    Invoke-WebRequest "https://github.com/jrsoftware/issrc/releases/download/$tag/innosetup-$innoVersion.exe" -OutFile $download -UseBasicParsing
    $actual = (Get-FileHash $download -Algorithm SHA256).Hash
    if ($actual -ne $innoSha256) {
        Remove-Item $download
        throw "Prüfsumme von Inno Setup stimmt nicht: $actual"
    }

    # /PORTABLE: keine Einträge in Registry, Startmenü oder Programmliste.
    $arguments = '/PORTABLE=1', '/CURRENTUSER', '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$folder`""
    $process = Start-Process $download -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0 -or -not (Test-Path $compiler)) { throw "Inno Setup ließ sich nicht entpacken (Code $($process.ExitCode))." }
    return $compiler
}

# Jedes mitgelieferte Paket muss mit genau seiner Version in den Lizenzhinweisen stehen.
function Assert-Notices([string[]] $DependencyFiles) {
    $notices = Get-Content (Join-Path $root 'licenses\THIRD-PARTY-NOTICES.txt') -Encoding UTF8
    $missing = foreach ($file in $DependencyFiles) {
        $libraries = (Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json).libraries
        foreach ($library in $libraries.PSObject.Properties) {
            if ($library.Value.type -in 'package', 'runtimepack') {
                $entry = $library.Name.Replace('runtimepack.', '').Replace('/', ' ')
                if ($notices -notcontains "  $entry") { $entry }
            }
        }
    }
    if ($missing) { throw "In licenses\THIRD-PARTY-NOTICES.txt fehlen: $(($missing | Sort-Object -Unique) -join ', ')" }
}

Push-Location $root
try {
    if (-not $Version) { $Version = (& dotnet msbuild src/OpenSentinel.Service -getProperty:Version).Trim() }

    $staging = Join-Path $artifacts 'staging'
    if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
    foreach ($part in 'Service', 'UI') {
        Invoke-Checked dotnet @(
            'publish', "src/OpenSentinel.$part", '--configuration', 'Release', '--runtime', 'win-x64', '--self-contained', 'true',
            '--output', (Join-Path $staging $part), "-p:Version=$Version", '--nologo', '--verbosity', 'quiet')
    }

    # Proprietär und hier nicht gebraucht, siehe docs/Decisions.md, Abschnitt 14.
    Remove-Item (Join-Path $staging 'Service\amd64') -Recurse
    Get-ChildItem $staging -Recurse -Filter *.pdb | Remove-Item

    $dependencies = (Join-Path $staging 'Service\OpenSentinel.Service.deps.json'), (Join-Path $staging 'UI\OpenSentinel.UI.deps.json')
    Assert-Notices $dependencies

    Copy-Item LICENSE (Join-Path $staging 'LICENSE.txt')
    $licenses = Join-Path $staging 'licenses'
    Copy-Item licenses $licenses -Recurse
    # Die Lizenzen der Laufzeit kommen aus genau den Paketen, die mitgeliefert werden.
    $packages = (& dotnet nuget locals global-packages --list).Split(' ', 2)[1].Trim()
    $runtimes = (Get-Content $dependencies[1] -Raw -Encoding UTF8 | ConvertFrom-Json).libraries.PSObject.Properties |
        Where-Object { $_.Value.type -eq 'runtimepack' } | ForEach-Object { $_.Name.Replace('runtimepack.', '') }
    foreach ($runtime in $runtimes) {
        $name, $runtimeVersion = $runtime.Split('/')
        $files = Get-ChildItem (Join-Path $packages "$($name.ToLowerInvariant())\$runtimeVersion") -File |
            Where-Object { $_.Name -match '^(LICENSE|THIRD-PARTY-NOTICES)' }
        if (-not $files) { throw "Keine Lizenz im Paket $name gefunden." }
        foreach ($file in $files) { Copy-Item $file.FullName (Join-Path $licenses "$name-$($file.BaseName).txt") }
    }

    New-Item -ItemType Directory -Force $Output | Out-Null
    Invoke-Checked (Get-InnoCompiler) @('/Qp', "/DAppVersion=$Version", "/DSourceDir=$staging", "/O$Output", 'installer\OpenSentinel.iss')

    $setup = Join-Path $Output "OpenSentinel-$Version-setup.exe"
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$setup.sha256", "$hash  $(Split-Path $setup -Leaf)`n")
    Write-Host "$setup ($([math]::Round((Get-Item $setup).Length / 1MB, 1)) MB), SHA-256 $hash"
}
finally {
    Pop-Location
}
