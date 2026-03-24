param(
    [string]$PublishedName
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    throw "Administrator rights are required to uninstall the driver package."
}

$serviceName = "WireGuardSplitTunnelDriver"
$installedSys = Join-Path $env:WINDIR "System32\drivers\wgsplitdrv.sys"

& sc.exe stop $serviceName | Out-Null
& sc.exe delete $serviceName | Out-Null
Remove-Item $installedSys -Force -ErrorAction SilentlyContinue

if ($PublishedName) {
    & pnputil.exe /delete-driver $PublishedName /uninstall /force
    exit $LASTEXITCODE
}

$publishedNames = @(
    pnputil /enum-drivers |
        Select-String -Pattern "Published Name:|Original Name:" |
        ForEach-Object { $_.ToString().Trim() }
)

$currentPublishedName = $null
foreach ($line in $publishedNames) {
    if ($line -like "Published Name:*") {
        $currentPublishedName = ($line -split ":\s*", 2)[1]
        continue
    }
    if ($line -like "Original Name:*") {
        $originalName = ($line -split ":\s*", 2)[1]
        if ($originalName -ieq "wgsplitdrv.inf" -and $currentPublishedName) {
            & pnputil.exe /delete-driver $currentPublishedName /uninstall /force
            exit $LASTEXITCODE
        }
    }
}

throw "Installed driver package 'wgsplitdrv.inf' was not found."
