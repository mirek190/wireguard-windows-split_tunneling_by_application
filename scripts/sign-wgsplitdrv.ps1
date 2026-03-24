param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SignToolPath {
    $roots = @(
        "C:\Program Files (x86)\Windows Kits\10\bin",
        "C:\Program Files\Windows Kits\10\bin"
    )
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) {
            continue
        }
        $candidate = Get-ChildItem $root -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "x64\signtool.exe" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if ($candidate) {
            return $candidate
        }
    }
    throw "signtool.exe was not found under the Windows Kits installation."
}

function Ensure-TestCertificate {
    param(
        [string]$Subject
    )

    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq $Subject } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1

    if (-not $cert) {
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $Subject `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -KeyAlgorithm RSA `
            -KeyLength 4096 `
            -HashAlgorithm sha256 `
            -KeyExportPolicy Exportable `
            -NotAfter (Get-Date).AddYears(5)
    }

    $tempCer = Join-Path $env:TEMP ("wgsplitdrv-" + $cert.Thumbprint + ".cer")
    Export-Certificate -Cert ("Cert:\LocalMachine\My\" + $cert.Thumbprint) -FilePath $tempCer -Force | Out-Null

    $existingRoot = Get-ChildItem Cert:\LocalMachine\Root |
        Where-Object { $_.Thumbprint -eq $cert.Thumbprint } |
        Select-Object -First 1
    if (-not $existingRoot) {
        Import-Certificate -FilePath $tempCer -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    }

    $existingTrustedPublisher = Get-ChildItem Cert:\LocalMachine\TrustedPublisher |
        Where-Object { $_.Thumbprint -eq $cert.Thumbprint } |
        Select-Object -First 1
    if (-not $existingTrustedPublisher) {
        Import-Certificate -FilePath $tempCer -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
    }

    Remove-Item $tempCer -Force -ErrorAction SilentlyContinue

    return $cert
}

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required to sign the driver package."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$buildScript = Join-Path $PSScriptRoot "build-wgsplitdrv.ps1"
$packageDir = Join-Path $repoRoot "wgsplitdrv\Release\wgsplitdrv"
$sysPath = Join-Path $packageDir "wgsplitdrv.sys"
$catPath = Join-Path $packageDir "wgsplitdrv.cat"
$signTool = Get-SignToolPath
$subject = "CN=WireGuard Split Tunnel Test"

if (-not $SkipBuild) {
    & powershell -ExecutionPolicy Bypass -File $buildScript -Configuration Release -Platform x64
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

if (-not (Test-Path $sysPath)) {
    throw "Built driver not found at '$sysPath'."
}
if (-not (Test-Path $catPath)) {
    throw "Catalog file not found at '$catPath'."
}

$cert = Ensure-TestCertificate -Subject $subject

& $signTool sign /v /fd SHA256 /sha1 $cert.Thumbprint /s My /sm $sysPath $catPath
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
