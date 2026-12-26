# Builds Tier-2 Linux x86-64 micro-fixtures (static musl ELF) from tests/fixtures/*.rs
# with rustc + rust-lld; no Linux toolchain needed. Output: target/fixtures/<name>[_nopie]
#   -Arch aarch64: those that are valid on arm64 Linux, into target/fixtures-arm64; one build each,
#   musl links them without PIE as it is. Needs `rustup target add aarch64-unknown-linux-musl`.
param([ValidateSet('x86_64', 'aarch64')][string]$Arch = 'x86_64')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$out = Join-Path $root 'target/fixtures'
$sources = Get-ChildItem (Join-Path $root 'tests/fixtures/*.rs')
if ($Arch -eq 'aarch64') {
  $out = Join-Path $root 'target/fixtures-arm64'
  # the others use x86-64 system call numbers, flag values or layouts
  $arm = 'a64bench', 'arch', 'children', 'epoll', 'fork_pipe', 'forklow', 'hello', 'inet', 'jobctl', 'net',
         'pipes', 'pty', 'restart', 'signals', 'threads', 'tmpfs'
  $sources = $sources | Where-Object { $arm -contains $_.BaseName }
}
New-Item -ItemType Directory -Force $out | Out-Null
$flags = Get-Item (Join-Path $root 'tests/fixtures/rustc.flags') # one place: scripts/ci/truth.py reads them too
$common = @('--target', "$Arch-unknown-linux-musl") + ((Get-Content -Raw $flags).Trim() -split '\s+')
$variants = @(@{ suffix = ''; extra = @() })
if ($Arch -eq 'x86_64') { $variants += @{ suffix = '_nopie'; extra = @('-C', 'relocation-model=static') } }
foreach ($src in $sources) {
  $name = $src.BaseName
  foreach ($v in $variants) {
    $dst = Join-Path $out ($name + $v.suffix)
    if ((Test-Path $dst) -and (Get-Item $dst).LastWriteTime -gt $src.LastWriteTime -and (Get-Item $dst).LastWriteTime -gt $flags.LastWriteTime) { continue }
    rustc @common @($v.extra) $src.FullName -o $dst
    if ($LASTEXITCODE -ne 0) { throw "fixture $name failed" }
  }
}
Write-Host "fixtures ok -> $out"
