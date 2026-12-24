# Ends what a step of init.ps1 started when the step takes too long, so that it fails and the
# gate goes on (only with GATE_KEEP_GOING). init.ps1 starts it and writes "NAME" into $File.
param([int]$Parent, [string]$File)
$ErrorActionPreference = 'SilentlyContinue'
$seen = ''; $since = Get-Date; $told = ''
$mine = @{} # what the gate has started, id -> start: an orphan has no parent to find it by later
while (Get-Process -Id $Parent) {
  Start-Sleep 10
  # Not Win32_Process: for that one Windows opens every process with the right to read its
  # memory, lsass.exe too. (ElapsedTime is the time of the start in these raw values.)
  $all = @(Get-CimInstance Win32_PerfRawData_PerfProc_Process)
  $alive = @{}; $all | ForEach-Object { $alive[[int]$_.IDProcess] = $_ }
  foreach ($id in @($mine.Keys)) { if (-not $alive[$id] -or $alive[$id].ElapsedTime -ne $mine[$id]) { $mine.Remove($id) } }
  do {
    $new = @($all | Where-Object {
        $up = [int]$_.CreatingProcessID
        -not $mine.ContainsKey([int]$_.IDProcess) -and $_.IDProcess -ne $PID -and ($up -eq $Parent -or
          # (ids are used again: a parent is older than its child)
          ($mine.ContainsKey($up) -and $mine[$up] -le $_.ElapsedTime)) })
    $new | ForEach-Object { $mine[[int]$_.IDProcess] = $_.ElapsedTime }
  } while ($new)
  $now = "$(Get-Content $File)"
  if ($now -ne $seen) { $seen = $now; $since = Get-Date; continue }
  $limit = if ($now -match '^(clippy|build-|unit-tests)') { 1500 } elseif ($now -like '*-tests') { 900 } else { 300 }
  if (-not $now -or ((Get-Date) - $since).TotalSeconds -lt $limit) { continue }
  # ours, or programs of ours whose parent ended before we saw them: they keep the step's log open
  $kids = @($all | Where-Object {
      $mine.ContainsKey([int]$_.IDProcess) -or ($_.Name -like '*winlinux*' -and -not $alive[[int]$_.CreatingProcessID]) })
  if ($told -ne $now) {
    # a hint of where it hung: who is there, how much processor time each has used
    $told = $now
    "HANG $now after $limit s" | Add-Content "$File.hangs"
    $kids | ForEach-Object {
      "  $($_.IDProcess) < $($_.CreatingProcessID) $([int]($_.PercentProcessorTime / 1e4)) ms, $($_.ThreadCount) threads: $($_.Name)"
    } | Select-Object -First 30 | Add-Content "$File.hangs"
  }
  # the daemon that later steps need stays
  $kids | Where-Object { $_.Name -notlike 'winlinux-dockerd*' -or $now -like '*-tests' } | ForEach-Object { Stop-Process -Id $_.IDProcess -Force }
}
