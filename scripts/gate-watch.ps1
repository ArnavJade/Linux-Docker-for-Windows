# Ends what a step of init.ps1 started when the step takes too long, so that it fails and the
# gate goes on (only with GATE_KEEP_GOING). init.ps1 starts it and writes "NAME" into $File.
param([int]$Parent, [string]$File)
$ErrorActionPreference = 'SilentlyContinue'
$seen = ''; $since = Get-Date
while (Get-Process -Id $Parent) {
  Start-Sleep 5
  $now = "$(Get-Content $File)"
  if ($now -ne $seen) { $seen = $now; $since = Get-Date; continue }
  $limit = if ($now -match '^(clippy|build-|unit-tests|.*-tests)') { 1500 } else { 420 }
  if (-not $now -or ((Get-Date) - $since).TotalSeconds -lt $limit) { continue }
  $all = @(Get-CimInstance Win32_Process)
  $kids = @(); $next = @($Parent)
  while ($next) {
    $next = @($all | Where-Object { $_.ParentProcessId -in $next -and $_.ProcessId -notin $kids -and $_.ProcessId -ne $PID } | ForEach-Object ProcessId)
    $kids += $next
  }
  # a hint of where it hung: who is there, how much processor time each has used
  "HANG $now after $limit s" | Add-Content "$File.hangs"
  $all | Where-Object { $_.ProcessId -in $kids } | ForEach-Object {
    $c = "$($_.CommandLine)"; if ($c.Length -gt 160) { $c = $c.Substring(0, 160) }
    "  $($_.ProcessId) < $($_.ParentProcessId) $([int](($_.KernelModeTime + $_.UserModeTime) / 1e4)) ms: $c"
  } | Select-Object -First 30 | Add-Content "$File.hangs"
  # daemons that later steps need stay (their command line has a state directory)
  $all | Where-Object { $_.ProcessId -in $kids -and $_.CommandLine -notlike '*dockerd-gate*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}
