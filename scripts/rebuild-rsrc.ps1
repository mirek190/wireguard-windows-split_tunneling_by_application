$ErrorActionPreference = 'Stop'

Remove-Item .\resources_amd64.syso -Force -ErrorAction SilentlyContinue

& 'C:\Users\mirek190\go\bin\rsrc.exe' `
    -manifest .\manifest.xml `
    -ico .\ui\icon\wireguard.ico `
    -o .\resources_amd64.syso
if ($LASTEXITCODE -ne 0) {
    throw "rsrc.exe failed with exit code $LASTEXITCODE"
}

go build -tags load_wgnt_from_rsrc -ldflags "-H windowsgui" -o .\wireguard.exe .
if ($LASTEXITCODE -ne 0) {
    throw "go build failed with exit code $LASTEXITCODE"
}

Add-Type -AssemblyName System.Drawing
$icon = [System.Drawing.Icon]::ExtractAssociatedIcon((Resolve-Path '.\wireguard.exe'))
$bitmap = $icon.ToBitmap()
$bitmap.Save('our-exe-icon-after-rsrc.png', [System.Drawing.Imaging.ImageFormat]::Png)
$bitmap.Dispose()
$icon.Dispose()

Get-Item .\resources_amd64.syso, .\wireguard.exe, .\our-exe-icon-after-rsrc.png | Select-Object Name, Length, LastWriteTime
