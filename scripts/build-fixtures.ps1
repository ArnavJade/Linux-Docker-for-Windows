# Builds Tier-2 Linux x86-64 micro-fixtures (static musl ELF) from tests/fixtures/*.rs
# with rustc + rust-lld; no Linux toolchain needed. Output: target/fixtures/<name>[_nopie]
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'target/fixtures'
New-Item -ItemType Directory -Force $out | Out-Null
$common = @('--target', 'x86_64-unknown-linux-musl', '-C', 'linker=rust-lld', '-C', 'linker-flavor=ld.lld',
            '-C', 'target-feature=+crt-static', '-C', 'opt-level=2', '--edition', '2024', '--cap-lints', 'allow')
foreach ($src in Get-ChildItem (Join-Path $root 'tests/fixtures/*.rs')) {
  $name = $src.BaseName
  foreach ($v in @(@{ suffix = ''; extra = @() }, @{ suffix = '_nopie'; extra = @('-C', 'relocation-model=static') })) {
    $dst = Join-Path $out ($name + $v.suffix)
    if ((Test-Path $dst) -and (Get-Item $dst).LastWriteTime -gt $src.LastWriteTime) { continue }
    rustc @common @($v.extra) $src.FullName -o $dst
    if ($LASTEXITCODE -ne 0) { throw "fixture $name failed" }
  }
}
Write-Host "fixtures ok -> $out"
