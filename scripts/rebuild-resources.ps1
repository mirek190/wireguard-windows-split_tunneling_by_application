$ErrorActionPreference = 'Stop'

$versionMatch = Get-Content .\version\version.go | Select-String 'Number\s*=\s*"([0-9.]+)"'
$versionLine = $versionMatch.Matches[0].Groups[1].Value
$parts = $versionLine.Split('.')
while ($parts.Count -lt 4) {
    $parts += '0'
}
$versionArray = ($parts[0..3] -join ',')

$rc = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\rc.exe'
$cvtres = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.43.34808\bin\Hostx64\x64\cvtres.exe'
$sdkInclude = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.22621.0'

Remove-Item .\resources_amd64.syso, .\resources_amd64.res, .\resources_amd64.obj -Force -ErrorAction SilentlyContinue
Remove-Item .\resources_build.rc -Force -ErrorAction SilentlyContinue

$resourceSource = Get-Content .\resources.rc -Raw
$defines = @"
#define WIREGUARD_VERSION_ARRAY $versionArray
#define WIREGUARD_VERSION_STR "$versionLine"

"@
Set-Content .\resources_build.rc ($defines + $resourceSource) -Encoding UTF8

& $rc /nologo /r `
    /I "$sdkInclude\um" `
    /I "$sdkInclude\shared" `
    /I "$sdkInclude\ucrt" `
    /I "$sdkInclude\winrt" `
    /fo .\resources_amd64.res `
    .\resources_build.rc
if ($LASTEXITCODE -ne 0) {
    throw "rc.exe failed with exit code $LASTEXITCODE"
}

& $cvtres /nologo /MACHINE:X64 /OUT:.\resources_amd64.obj .\resources_amd64.res
if ($LASTEXITCODE -ne 0) {
    throw "cvtres.exe failed with exit code $LASTEXITCODE"
}

Move-Item .\resources_amd64.obj .\resources_amd64.syso -Force

go build -tags load_wgnt_from_rsrc -ldflags "-H windowsgui" -o .\wireguard.exe .
if ($LASTEXITCODE -ne 0) {
    throw "go build failed with exit code $LASTEXITCODE"
}

Get-Item .\resources_amd64.syso, .\wireguard.exe | Select-Object Name, Length, LastWriteTime
