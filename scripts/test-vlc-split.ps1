$before = (Get-Counter '\Memory\Pool Nonpaged Bytes').CounterSamples[0].CookedValue
$p = Start-Process 'C:\Program Files\VideoLAN\VLC\vlc.exe' -ArgumentList '-I', 'dummy', 'http://commondatastorage.googleapis.com/gtv-videos-bucket/sample/BigBuckBunny.mp4', '--play-and-exit' -PassThru
Start-Sleep -Seconds 3
$stats = & .\wireguard.exe /splittunnelstats vlc-test 2>&1 | Out-String
$mid = (Get-Counter '\Memory\Pool Nonpaged Bytes').CounterSamples[0].CookedValue
try {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
} catch {
}
Start-Sleep -Seconds 2
$after = (Get-Counter '\Memory\Pool Nonpaged Bytes').CounterSamples[0].CookedValue
[pscustomobject]@{
    Before = $before
    Mid    = $mid
    After  = $after
    Stats  = $stats
} | Format-List
