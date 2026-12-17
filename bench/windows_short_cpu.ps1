$ErrorActionPreference = 'Stop'

function Get-CpuCounter {
    $counter = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'"
    if ($null -eq $counter) { throw 'Contador agregado do Windows indisponivel.' }
    [ordered]@{
        utc = [DateTimeOffset]::UtcNow.ToString('o')
        idle100ns = [long]$counter.PercentProcessorTime
        timestamp100ns = [long]$counter.Timestamp_Sys100NS
    }
}

$old = Get-CpuCounter
$rows = @(for ($n = 1; $n -le 6; $n++) {
    Start-Sleep -Seconds 5
    $new = Get-CpuCounter
    $elapsed = $new.timestamp100ns - $old.timestamp100ns
    $idle = $new.idle100ns - $old.idle100ns
    if ($elapsed -le 0 -or $idle -lt 0 -or $idle -gt $elapsed) {
        throw 'Delta invalido do contador de CPU do Windows.'
    }
    $busy = 100 * ($elapsed - $idle) / $elapsed
    [ordered]@{
        startUTC = $old.utc
        endUTC = $new.utc
        elapsedSeconds = $elapsed / 10000000
        busyPercent = [Math]::Round($busy, 4)
        passed = ($elapsed -ge 45000000 -and $elapsed -le 75000000 -and $busy -le 25)
    }
    $old = $new
})

[ordered]@{
    scope = 'Abertura funcional Windows: seis intervalos, sem descarte'
    cpuCeilingPercent = 25
    passed = ($rows.Count -eq 6 -and @($rows | Where-Object { -not $_.passed }).Count -eq 0)
    intervals = $rows
} | ConvertTo-Json -Depth 5
