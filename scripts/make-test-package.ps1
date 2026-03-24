param(
    [string]$PackageName = "wireguard-splittunnel-test-x64"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$distRoot = Join-Path $repoRoot "dist"
$packageRoot = Join-Path $distRoot $PackageName
$driverSourceRoot = Join-Path $repoRoot "wgsplitdrv\Release\wgsplitdrv"
$driverSignScript = Join-Path $PSScriptRoot "sign-wgsplitdrv.ps1"
$certPath = Join-Path $packageRoot "WireGuardSplitTunnelTest.cer"
$zipPath = Join-Path $distRoot ($PackageName + ".zip")

if (-not (Test-Path $driverSignScript)) {
    throw "Driver signing script not found at '$driverSignScript'."
}

& powershell -ExecutionPolicy Bypass -File $driverSignScript -SkipBuild
if ($LASTEXITCODE -ne 0) {
    throw "Driver signing failed with exit code $LASTEXITCODE."
}

New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
if (Test-Path $packageRoot) {
    Remove-Item -Recurse -Force $packageRoot
}

New-Item -ItemType Directory -Force -Path $packageRoot | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $packageRoot "wgsplitdrv") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $packageRoot "ui\icon") | Out-Null

Copy-Item (Join-Path $repoRoot "wireguard.exe") $packageRoot -Force
Copy-Item (Join-Path $repoRoot "wireguard.dll") $packageRoot -Force
Copy-Item (Join-Path $repoRoot "ui\icon\wireguard.ico") (Join-Path $packageRoot "ui\icon") -Force
Copy-Item (Join-Path $repoRoot "ui\icon\green-dot.ico") (Join-Path $packageRoot "ui\icon") -Force
Copy-Item (Join-Path $repoRoot "ui\icon\red-dot.ico") (Join-Path $packageRoot "ui\icon") -Force
Copy-Item (Join-Path $repoRoot "ui\icon\dot.ico") (Join-Path $packageRoot "ui\icon") -Force
Copy-Item (Join-Path $driverSourceRoot "wgsplitdrv.inf") (Join-Path $packageRoot "wgsplitdrv") -Force
Copy-Item (Join-Path $driverSourceRoot "wgsplitdrv.sys") (Join-Path $packageRoot "wgsplitdrv") -Force
Copy-Item (Join-Path $driverSourceRoot "wgsplitdrv.cat") (Join-Path $packageRoot "wgsplitdrv") -Force

$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=WireGuard Split Tunnel Test" } | Select-Object -First 1
if (-not $cert) {
    throw "Certificate 'CN=WireGuard Split Tunnel Test' was not found in LocalMachine\My."
}
Export-Certificate -Cert $cert -FilePath $certPath -Force | Out-Null

$installScript = @'
param(
    [string]$InstallDir = "$env:ProgramFiles\WireGuard Split Tunnel Test"
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-ServiceIfPresent {
    param([string]$Name)
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 500
    }
}

function Test-ServiceExists {
    param([string]$Name)
    $output = sc.exe query $Name 2>$null
    return $LASTEXITCODE -eq 0 -and ($output | Select-String -Pattern "SERVICE_NAME") -ne $null
}

function Wait-ServiceExists {
    param(
        [string]$Name,
        [int]$Attempts = 80,
        [int]$DelayMilliseconds = 250
    )
    for ($i = 0; $i -lt $Attempts; $i++) {
        if (Test-ServiceExists $Name) {
            return $true
        }
        Start-Sleep -Milliseconds $DelayMilliseconds
    }
    return $false
}

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required."
}

$bundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$certPath = Join-Path $bundleRoot "WireGuardSplitTunnelTest.cer"

Get-Process wireguard -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-ServiceIfPresent "WireGuardSplitTunnel"
Stop-ServiceIfPresent "WireGuardSplitTunnelDriver"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item (Join-Path $bundleRoot "*") $InstallDir -Recurse -Force

Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null

$bcd = (bcdedit /enum) 2>$null
if ($bcd -notmatch "testsigning\s+Yes") {
    Write-Warning "Test-signing mode could not be confirmed from bcdedit output. If driver load fails with a signature error, verify that test-signing is enabled and that Secure Boot / Memory Integrity are not blocking test-signed drivers."
}

$exePath = Join-Path $InstallDir "wireguard.exe"
& $exePath /installsplittunneldriver
if ($LASTEXITCODE -ne 0) {
    throw "Split-tunnel driver installation failed with exit code $LASTEXITCODE."
}

& $exePath /installsplittunnelservice
if ($LASTEXITCODE -ne 0) {
    throw "Split-tunnel service installation failed with exit code $LASTEXITCODE."
}

if (-not (Wait-ServiceExists "WireGuardSplitTunnelDriver")) {
    throw "Split-tunnel driver service was not created."
}
if (-not (Wait-ServiceExists "WireGuardSplitTunnel")) {
    throw "Split-tunnel service was not created."
}

Write-Host "Installed to $InstallDir"
Write-Host "Split-tunnel driver and split service are installed."
Write-Host "Launch later with: $exePath"
'@
Set-Content -Path (Join-Path $packageRoot "install.ps1") -Value $installScript -Encoding UTF8

$uninstallScript = @'
param(
    [string]$InstallDir = "$env:ProgramFiles\WireGuard Split Tunnel Test"
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ServiceExists {
    param([string]$Name)
    return $null -ne (Get-Service -Name $Name -ErrorAction SilentlyContinue)
}

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required."
}

$exePath = Join-Path $InstallDir "wireguard.exe"
if (Test-Path $exePath) {
    if (Test-ServiceExists "WireGuardSplitTunnel") {
        & $exePath /uninstallsplittunnelservice
    }
    if (Test-ServiceExists "WireGuardSplitTunnelDriver") {
        & $exePath /uninstallsplittunneldriver
    }
    if (Test-ServiceExists "WireGuardManager") {
        & $exePath /uninstallmanagerservice
    }
}

Start-Sleep -Seconds 1
Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
'@
Set-Content -Path (Join-Path $packageRoot "uninstall.ps1") -Value $uninstallScript -Encoding UTF8

$readme = @'
WireGuard Split Tunnel Test Package

Contents:
- wireguard.exe
- wireguard.dll
- ui\icon\wireguard.ico
- ui\icon\green-dot.ico
- ui\icon\red-dot.ico
- ui\icon\dot.ico
- wgsplitdrv\wgsplitdrv.inf/.sys/.cat
- WireGuardSplitTunnelTest.cer
- install.ps1
- uninstall.ps1

Install:
1. Run PowerShell as Administrator.
2. Enable test-signing and reboot:
   bcdedit /set testsigning on
3. Run:
   powershell -ExecutionPolicy Bypass -File .\install.ps1

Notes:
- This is an unsigned/test build.
- The split-tunnel driver is test-signed and requires trust of the bundled certificate.
- The driver will not load unless Windows test-signing mode is enabled.
- The install script imports the certificate into LocalMachine\Root and LocalMachine\TrustedPublisher.
- The install script does not auto-start the GUI. Run wireguard.exe manually later.

Uninstall:
1. Run PowerShell as Administrator.
2. Run:
   powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

Optional cleanup of the staged driver package:
1. Run:
   pnputil /enum-drivers
2. Find the Published Name for wgsplitdrv.inf
3. Remove it with:
   pnputil /delete-driver oemXXX.inf /uninstall /force
'@
Set-Content -Path (Join-Path $packageRoot "README.txt") -Value $readme -Encoding UTF8

if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}
Compress-Archive -Path (Join-Path $packageRoot "*") -DestinationPath $zipPath -Force

Write-Host "Created package directory: $packageRoot"
Write-Host "Created package zip: $zipPath"
