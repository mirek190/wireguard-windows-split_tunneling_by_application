param(
    [string]$PackageName = "wireguard-splittunnel-test-x64"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$distRoot = Join-Path $repoRoot "dist"
$packageRoot = Join-Path $distRoot $PackageName
$driverSourceRoot = Join-Path $repoRoot "wgsplitdrv\Release\wgsplitdrv"
$certPath = Join-Path $packageRoot "WireGuardSplitTunnelTest.cer"
$zipPath = Join-Path $distRoot ($PackageName + ".zip")

New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
if (Test-Path $packageRoot) {
    Remove-Item -Recurse -Force $packageRoot
}

New-Item -ItemType Directory -Force -Path $packageRoot | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $packageRoot "wgsplitdrv") | Out-Null

Copy-Item (Join-Path $repoRoot "wireguard.exe") $packageRoot -Force
Copy-Item (Join-Path $repoRoot "wireguard.dll") $packageRoot -Force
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

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required."
}

$bundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$certPath = Join-Path $bundleRoot "WireGuardSplitTunnelTest.cer"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item (Join-Path $bundleRoot "*") $InstallDir -Recurse -Force

Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $certPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null

$bcd = (bcdedit /enum) 2>$null
if ($bcd -notmatch "testsigning\s+Yes") {
    Write-Warning "Test-signing mode does not appear to be enabled. The split-tunnel driver may fail to load until 'bcdedit /set testsigning on' is applied and the machine is rebooted."
}

$exePath = Join-Path $InstallDir "wireguard.exe"
& $exePath /installmanagerservice
if ($LASTEXITCODE -ne 0) {
    throw "Manager/split-tunnel installation failed with exit code $LASTEXITCODE."
}

Write-Host "Installed to $InstallDir"
Write-Host "Launch with: $exePath"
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

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required."
}

$exePath = Join-Path $InstallDir "wireguard.exe"
if (Test-Path $exePath) {
    & $exePath /uninstallmanagerservice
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
- wgsplitdrv\wgsplitdrv.inf/.sys/.cat
- WireGuardSplitTunnelTest.cer
- install.ps1
- uninstall.ps1

Install:
1. Run PowerShell as Administrator.
2. If needed, enable test-signing and reboot:
   bcdedit /set testsigning on
3. Run:
   powershell -ExecutionPolicy Bypass -File .\install.ps1

Notes:
- This is an unsigned/test build.
- The split-tunnel driver is test-signed and requires trust of the bundled certificate.
- The install script imports the certificate into LocalMachine\Root and LocalMachine\TrustedPublisher.
'@
Set-Content -Path (Join-Path $packageRoot "README.txt") -Value $readme -Encoding UTF8

if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}
Compress-Archive -Path (Join-Path $packageRoot "*") -DestinationPath $zipPath -Force

Write-Host "Created package directory: $packageRoot"
Write-Host "Created package zip: $zipPath"
