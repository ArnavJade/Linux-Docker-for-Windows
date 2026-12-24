# Ends what a step of init.ps1 started when the step takes too long, so that it fails and the
# gate goes on (only with GATE_KEEP_GOING). init.ps1 starts it and writes "NAME" into $File.
param([int]$Parent, [string]$File)
$ErrorActionPreference = 'SilentlyContinue'
$seen = ''; $since = Get-Date; $told = ''
$mine = @{} # what the gate has started, id -> start: an orphan has no parent to find it by later
while (Get-Process -Id $Parent) {
  Start-Sleep 10
  $all = @(Get-CimInstance Win32_Process)
  $alive = @{}; $all | ForEach-Object { $alive[[int]$_.ProcessId] = $_ }
  foreach ($id in @($mine.Keys)) { if (-not $alive[$id] -or $alive[$id].CreationDate -ne $mine[$id]) { $mine.Remove($id) } }
  do {
    $new = @($all | Where-Object {
        $up = [int]$_.ParentProcessId
        -not $mine.ContainsKey([int]$_.ProcessId) -and $_.ProcessId -ne $PID -and ($up -eq $Parent -or
          # (ids are used again: a parent is older than its child)
          ($mine.ContainsKey($up) -and $mine[$up] -le $_.CreationDate)) })
    $new | ForEach-Object { $mine[[int]$_.ProcessId] = $_.CreationDate }
  } while ($new)
  $now = "$(Get-Content $File)"
  if ($now -ne $seen) { $seen = $now; $since = Get-Date; continue }
  $limit = if ($now -match '^(clippy|build-|unit-tests|.*-tests)') { 1500 } else { 300 }
  if (-not $now -or ((Get-Date) - $since).TotalSeconds -lt $limit) { continue }
  $kids = @($all | Where-Object { $mine.ContainsKey([int]$_.ProcessId) })
  if ($told -ne $now) {
    # a hint of where it hung: who is there, how much processor time each has used
    $told = $now
    "HANG $now after $limit s" | Add-Content "$File.hangs"
    $kids | ForEach-Object {
      $c = "$($_.CommandLine)"; if ($c.Length -gt 160) { $c = $c.Substring(0, 160) }
      "  $($_.ProcessId) < $($_.ParentProcessId) $([int](($_.KernelModeTime + $_.UserModeTime) / 1e4)) ms: $c"
    } | Select-Object -First 30 | Add-Content "$File.hangs"
  }
  # daemons that later steps need stay (their command line has a state directory)
  $kids | Where-Object { $_.CommandLine -notlike '*dockerd-gate*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}
