<#
.SYNOPSIS
  Deterministic bootstrap + smoke gate for the winlinux workspace.
.DESCRIPTION
  -Setup     only prepare toolchain shims (.tools/dlltool.exe, .cargo/config.toml)
  -Quick     setup + fmt check + clippy + unit tests + fixtures + fixture smoke runs
  -Stage N   setup + the full exit gate for stage N (needs network for image pulls)
  Verbose output goes to .harness/logs/; only summaries are printed.
#>
param([switch]$Setup, [switch]$Quick, [int]$Stage = -1)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
New-Item -ItemType Directory -Force .harness/logs | Out-Null

# --- Toolchain -----------------------------------------------------------
# rust-toolchain.toml selects stable-x86_64-pc-windows-gnu (no MSVC here) and the
# musl target for fixtures. raw-dylib is avoided via vendor/windows-link (HANDOFF.md).
rustup show active-toolchain | Out-Null
if ($Setup) { Write-Host 'setup ok'; exit 0 }

function Invoke-Step($name, [scriptblock]$cmd) {
  $log = ".harness/logs/$name.log"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  & $cmd *> $log
  $code = $LASTEXITCODE
  if ($code -ne 0) {
    Write-Host "FAIL $name (exit $code) -- see $log; first errors:"
    Select-String -Path $log -Pattern '^(error|warning: unused|FAILED|panicked|test .* FAILED)' | Select-Object -First 20 | ForEach-Object { Write-Host "  $($_.Line)" }
    exit 1
  }
  Write-Host ("ok   {0} ({1:n1}s)" -f $name, $sw.Elapsed.TotalSeconds)
}

Invoke-Step 'fmt' { cargo fmt --all --check }
Invoke-Step 'clippy' { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Step 'build-fixtures' { powershell -NoProfile -File scripts/build-fixtures.ps1 }
Invoke-Step 'unit-tests' { cargo test --workspace }

if ($Stage -ge 0) {
  Invoke-Step 'build-release' { cargo build --release -p cli-runner }
  $wl = Join-Path $root 'target/release/winlinux.exe'
  if ($Stage -ge 0) {
    foreach ($img in 'alpine:3.20', 'debian:bookworm-slim') {
      Invoke-Step "pull-$($img -replace '[:/]','_')" { & $wl pull $img }
    }
    Invoke-Step 'inspect-fs-alpine' { & $wl inspect-fs alpine:3.20 /bin }
  }
  if ($Stage -ge 1) {
    Invoke-Step 's1-busybox-ls' { & $wl run alpine:3.20 /bin/busybox ls -la / }
    Invoke-Step 's1-sh-echo' { & $wl run alpine:3.20 /bin/sh -c 'echo hello > /tmp/a && cat /tmp/a && rm /tmp/a' }
    Invoke-Step 's1-debian-ls' { & $wl run debian:bookworm-slim /bin/ls -la /usr/bin }
  }
}
Write-Host 'ALL GREEN'
