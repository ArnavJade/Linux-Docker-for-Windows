#!/bin/bash
# Runs sweep.sh for at most MINUTES. What has no result by then is a FAIL with "rc=hang", and sweep-NAME.why
# says which processes were left, what their threads wait for, and which of them cannot be ended.
# Usage: sweep-watch.sh MINUTES [NAME...]; SHARD as for sweep.sh.
# In run 51971465259 something held the output of the step: GitHub's limits of 25 and 40 minutes ended
# nothing, and the log was lost with the machine. So the sweep writes to a file, and nobody waits for it.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 1
L=.harness/logs m=$1; shift; mkdir -p $L
set -m # a process group of its own, to end all of it
CLEAN=1 bash scripts/ci/sweep.sh -j 2 "$@" >$L/sweep.out 2>&1 </dev/null &
p=$! end=$((SECONDS + m * 60))
while kill -0 $p 2>/dev/null && [ $SECONDS -lt $end ]; do sleep 2; done
cat $L/sweep.out
kill -0 $p 2>/dev/null || exit 0

# Not Win32_Process: Windows would open every process with the right to read its memory (gate-watch.ps1).
look() {
  timeout 60 powershell -NoProfile -Command '
    $o = Get-CimInstance Win32_OperatingSystem
    "memory free: $([int]($o.FreePhysicalMemory/1024)) MB, commit free: $([int]($o.FreeVirtualMemory/1024)) MB"
    Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -match "winlinux|timeout|xargs|python" } | Sort-Object IDProcess | Select-Object -First 60 | ForEach-Object {
      $w = (Get-Process -Id $_.IDProcess -ErrorAction SilentlyContinue).Threads | Group-Object { "$($_.ThreadState) $($_.WaitReason)" } | ForEach-Object { "$($_.Count) $($_.Name)" }
      "$($_.IDProcess) < $($_.CreatingProcessID) $($_.Name): $([int]($_.PercentProcessorTime/1e4)) ms, $([int]($_.PrivateBytes/1MB)) MB, $($_.HandleCount) handles; threads: $($w -join ", ")"
    }' </dev/null 2>&1 | tr -d '\r'
}
{ echo "after $m minutes:"; look; } >$L/hang.txt
kill -9 -- -$p 2>/dev/null # no further tests
: >$L/hung.txt
timeout 60 taskkill /F /IM winlinux.exe </dev/null >$L/hang-kill.txt 2>&1
sleep 5
{ echo "left after taskkill:"; look; grep -v '^SUCCESS' $L/hang-kill.txt | head -20; } >>$L/hang.txt
cat $L/hang.txt
for f in $(cat $L/sweep-started.txt); do
  grep -q " $f " $L/sweep-summary.txt || { echo "FAIL $f rc=hang $((m * 60))s" | tee -a $L/hung.txt; cp $L/hang.txt $L/sweep-$f.why; }
done
cat $L/hung.txt >>$L/sweep-summary.txt
exit 0 # the step "All passed" judges
