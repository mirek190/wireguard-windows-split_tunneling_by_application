$ErrorActionPreference = 'Stop'

$depDir = '.\.deps-im'
$zip = Join-Path $depDir 'imagemagick.zip'
$dst = Join-Path $depDir 'imagemagick'
$convert = Join-Path $dst 'convert.exe'

New-Item -ItemType Directory -Force -Path $depDir | Out-Null

if (!(Test-Path $convert)) {
    curl.exe -L "https://download.wireguard.com/windows-toolchain/distfiles/ImageMagick-7.0.8-42-portable-Q16-x64.zip" -o $zip
    if ($LASTEXITCODE -ne 0) {
        throw "ImageMagick download failed with exit code $LASTEXITCODE"
    }
    if (Test-Path $dst) {
        Remove-Item $dst -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    tar -xf $zip -C $dst convert.exe colors.xml delegates.xml
}

& $convert -background none .\ui\icon\wireguard.svg -define icon:auto-resize="256,192,128,96,64,48,40,32,24,20,16" -compress zip .\ui\icon\wireguard.ico
if ($LASTEXITCODE -ne 0) {
    throw "convert.exe failed with exit code $LASTEXITCODE"
}

& .\scripts\rebuild-rsrc.ps1
if ($LASTEXITCODE -ne 0) {
    throw "resource rebuild failed with exit code $LASTEXITCODE"
}

Get-Item .\ui\icon\wireguard.ico, .\wireguard.exe | Select-Object Name, Length, LastWriteTime
