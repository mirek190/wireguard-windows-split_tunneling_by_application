param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$buildScript = Join-Path $PSScriptRoot "build-wgsplitdrv.ps1"
$signScript = Join-Path $PSScriptRoot "sign-wgsplitdrv.ps1"
$packageInf = Join-Path $repoRoot "wgsplitdrv\Release\wgsplitdrv\wgsplitdrv.inf"
$packageSys = Join-Path $repoRoot "wgsplitdrv\Release\wgsplitdrv\wgsplitdrv.sys"
$installedSys = Join-Path $env:WINDIR "System32\drivers\wgsplitdrv.sys"
$serviceName = "WireGuardSplitTunnelDriver"

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required to install the driver package."
}

if (-not $SkipBuild) {
    & powershell -ExecutionPolicy Bypass -File $buildScript -Configuration Release -Platform x64
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

if (-not (Test-Path $packageInf)) {
    throw "Built INF not found at '$packageInf'."
}
if (-not (Test-Path $packageSys)) {
    throw "Built SYS not found at '$packageSys'."
}

& powershell -ExecutionPolicy Bypass -File $signScript -SkipBuild
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& pnputil.exe /add-driver $packageInf /install
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Copy-Item $packageSys $installedSys -Force

$serviceExists = (sc.exe query $serviceName 2>$null | Select-String -Pattern "SERVICE_NAME") -ne $null
if (-not $serviceExists) {
    & sc.exe create $serviceName type= kernel start= demand error= normal binPath= $installedSys DisplayName= "WireGuard Split Tunnel Driver"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
else {
    & sc.exe config $serviceName type= kernel start= demand error= normal binPath= $installedSys DisplayName= "WireGuard Split Tunnel Driver"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

& sc.exe start $serviceName
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1056) {
    exit $LASTEXITCODE
}
