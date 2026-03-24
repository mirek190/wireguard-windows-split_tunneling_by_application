$health = & .\wireguard.exe /splittunnelhealth 2>&1 | Out-String
$proxyPid = 0
if ($health -match 'proxy_pid=(\d+)') {
    $proxyPid = [int]$Matches[1]
}
if ($proxyPid -le 0) {
    throw "Unable to determine split-tunnel proxy PID"
}

$vlc = Start-Process 'C:\Program Files\VideoLAN\VLC\vlc.exe' -ArgumentList '-I', 'dummy', 'http://commondatastorage.googleapis.com/gtv-videos-bucket/sample/BigBuckBunny.mp4', '--play-and-exit' -PassThru
Start-Sleep -Seconds 3

$vlcConns = Get-NetTCPConnection -OwningProcess $vlc.Id -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
$proxyConns = Get-NetTCPConnection -OwningProcess $proxyPid -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
$stats = & .\wireguard.exe /splittunnelstats vlc-test 2>&1 | Out-String

try {
    Stop-Process -Id $vlc.Id -Force -ErrorAction SilentlyContinue
} catch {
}

[pscustomobject]@{
    ProxyPid = $proxyPid
    VlcPid = $vlc.Id
    VlcConnections = $vlcConns
    ProxyConnections = $proxyConns
    Stats = $stats
} | Format-List
