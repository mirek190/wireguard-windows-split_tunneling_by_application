param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",

    [ValidateSet("x64")]
    [string]$Platform = "x64"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$msbuild = "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
$vcTargetsPath = Join-Path $repoRoot ".toolchain\vctargets\"
$project = Join-Path $repoRoot "wgsplitdrv\wgsplitdrv.vcxproj"

if (-not (Test-Path $msbuild)) {
    throw "MSBuild not found at '$msbuild'."
}

if (-not (Test-Path $vcTargetsPath)) {
    throw "WDK VC targets overlay not found at '$vcTargetsPath'."
}

& $msbuild $project `
    /t:Build `
    "/p:Configuration=$Configuration" `
    "/p:Platform=$Platform" `
    "/p:VCTargetsPath=$vcTargetsPath" `
    /m `
    /nologo

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
