# Poor man's stack dump of a running winlinux.exe (no debugger on this machine).
# For each thread: suspend, read RIP/RSP, scan up to 64 KiB of stack for values that
# point into winlinux.exe and symbolize them with llvm-nm. Scanned values include
# stale ones, so read the first few frames per thread as the likely call chain.
# Usage: powershell -NoProfile -File scripts/debug/stackscan.ps1 -ProcessId <pid> [-Frames 12]
param([Parameter(Mandatory)][int]$ProcessId, [int]$Frames = 12)
$ErrorActionPreference = 'Stop'
# Reading another process's memory from PowerShell is also what tools that steal passwords do:
# only for our own processes, and not on a machine whose virus scanner is not yours to configure.
if ((Get-Process -Id $ProcessId).ProcessName -notlike 'winlinux*') { throw "$ProcessId is not winlinux" }

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class StackScan {
    [DllImport("kernel32")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32")] static extern IntPtr OpenThread(uint a, bool i, int tid);
    [DllImport("kernel32")] static extern uint SuspendThread(IntPtr h);
    [DllImport("kernel32")] static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32")] static extern bool GetThreadContext(IntPtr h, IntPtr ctx);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32")] static extern bool ReadProcessMemory(IntPtr p, IntPtr a, byte[] b, IntPtr n, out IntPtr r);
    // Returns per thread: [rip, rsp, candidate return addresses...]
    public static List<ulong[]> Scan(int pid, int[] tids, ulong lo, ulong hi) {
        var res = new List<ulong[]>();
        IntPtr proc = OpenProcess(0x0410, false, pid); // QUERY_INFORMATION | VM_READ
        IntPtr raw = Marshal.AllocHGlobal(1232 + 16);
        IntPtr ctx = new IntPtr((raw.ToInt64() + 15) & ~15L);
        foreach (int tid in tids) {
            IntPtr th = OpenThread(0x000A, false, tid); // SUSPEND_RESUME | GET_CONTEXT
            if (th == IntPtr.Zero) continue;
            var outv = new List<ulong>();
            SuspendThread(th);
            for (int i = 0; i < 1232; i += 8) Marshal.WriteInt64(ctx, i, 0);
            Marshal.WriteInt32(ctx, 0x30, 0x100003); // CONTEXT_CONTROL | CONTEXT_INTEGER
            bool ok = GetThreadContext(th, ctx);
            byte[] stack = new byte[65536];
            ulong rsp = 0, rip = 0; IntPtr got = IntPtr.Zero;
            if (ok) {
                rsp = (ulong)Marshal.ReadInt64(ctx, 0x98);
                rip = (ulong)Marshal.ReadInt64(ctx, 0xF8);
                // read page by page: the stack may end before 64 KiB
                int n = 0;
                for (; n < stack.Length; n += 4096) {
                    byte[] pg = new byte[4096];
                    ulong addr = (n == 0) ? rsp : ((rsp & ~4095UL) + (ulong)n);
                    if (!ReadProcessMemory(proc, new IntPtr((long)addr), pg, new IntPtr(4096 - (int)(addr & 4095)), out got)) break;
                    Array.Copy(pg, 0, stack, n, (int)got);
                    if (n == 0) n = (int)got - 4096; // realign to page boundary
                }
                outv.Add(rip); outv.Add(rsp);
                int len = Math.Min(n + 4096, stack.Length);
                for (int i = 0; i + 8 <= len; i += 8) {
                    ulong v = BitConverter.ToUInt64(stack, i);
                    if (v >= lo && v < hi) outv.Add(v);
                }
            }
            ResumeThread(th);
            CloseHandle(th);
            outv.Insert(0, (ulong)tid);
            res.Add(outv.ToArray());
        }
        Marshal.FreeHGlobal(raw);
        CloseHandle(proc);
        return res;
    }
}
'@

$p = Get-Process -Id $ProcessId
$mod = $p.MainModule
$base = [uint64]$mod.BaseAddress.ToInt64()
$hi = $base + [uint64]$mod.ModuleMemorySize
$exe = $mod.FileName

$nm = Get-ChildItem "$env:USERPROFILE\.rustup\toolchains\*\lib\rustlib\*\bin\llvm-nm.exe" | Select-Object -First 1
$syms = & $nm.FullName --defined-only --demangle --numeric-sort $exe 2>$null |
    ForEach-Object { if ($_ -match '^([0-9a-f]+) [tT] (.+)$') { [pscustomobject]@{ A = [Convert]::ToUInt64($Matches[1], 16); N = $Matches[2] } } }
$addrs = [uint64[]]($syms | ForEach-Object A)
$imageBase = [uint64]0x140000000

function Resolve-Addr([uint64]$v) {
    [uint64]$va = [uint64]([decimal]$v - [decimal]$base + [decimal]$imageBase)
    $i = [Array]::BinarySearch($addrs, $va)
    if ($i -lt 0) { $i = (-bnot $i) - 1 }
    if ($i -lt 0) { return ('exe+{0:x}' -f [uint64]([decimal]$v - [decimal]$base)) }
    $n = $syms[$i].N
    if ($n.Length -gt 110) { $n = $n.Substring(0, 110) }
    '{0}+{1:x}' -f $n, [uint64]([decimal]$va - [decimal]$addrs[$i])
}

$tids = [int[]]($p.Threads | ForEach-Object Id)
foreach ($t in [StackScan]::Scan($ProcessId, $tids, $base, $hi)) {
    if ($t.Length -lt 3) { "thread $($t[0]): no context"; continue }
    $rip = $t[1]
    $where = if ($rip -ge $base -and $rip -lt $hi) { Resolve-Addr $rip } else {
        $m = $p.Modules | Where-Object { $rip -ge [uint64]$_.BaseAddress.ToInt64() -and $rip -lt ([uint64]$_.BaseAddress.ToInt64() + [uint64]$_.ModuleMemorySize) } | Select-Object -First 1
        if ($m) { '{0}+{1:x}' -f $m.ModuleName, ($rip - [uint64]$m.BaseAddress.ToInt64()) } else { 'rip {0:x} (guest/stub?)' -f $rip }
    }
    "thread $($t[0]): $where"
    $seen = @{}
    $k = 0
    $cands = if ($t.Length -gt 3) { $t[3..($t.Length - 1)] } else { @() }
    foreach ($v in $cands) {
        $r = Resolve-Addr $v
        if ($seen.ContainsKey($r)) { continue }
        $seen[$r] = 1
        "    $r"
        if (++$k -ge $Frames) { break }
    }
}
