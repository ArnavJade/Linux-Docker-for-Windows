"""Stacks of all processes of ours, with names, for scripts/ci/probe.sh on a CI machine: a
debugger that only looks (cdb -pv), names from the symbol tables of our programs.
Reads the memory of other processes: not for a machine whose virus scanner is not yours."""
import bisect, glob, os, re, subprocess, sys

exes = {"winlinux": sys.argv[1], "winlinux_dockerd": "target/debug/winlinux-dockerd.exe"}
kits = r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
nm = glob.glob(os.path.expanduser("~/.rustup/toolchains/*gnu/lib/rustlib/*/bin/llvm-nm.exe"))
tables = {}
for mod, exe in exes.items():
    if nm and os.path.exists(exe):
        t = subprocess.run([nm[0], "--demangle", "--numeric-sort", exe], capture_output=True, text=True, errors="replace").stdout
        rows = [l.split(" ", 2) for l in t.splitlines()]
        rows = [(int(r[0], 16), r[2]) for r in rows if len(r) == 3 and r[1] in "tTrR" and r[0].strip()]
        base = next((a for a, n in rows if n == "__ImageBase"), 0x140000000)
        rows = [r for r in rows if not r[1].startswith(".")]
        tables[mod] = (base, [r[0] for r in rows], [r[1] for r in rows])


def name(m):
    mod, off = m[1], int(m[2], 16)
    if mod not in tables:
        return m[0]
    base, at, names = tables[mod]
    i = bisect.bisect_right(at, base + off) - 1
    return f"{names[i]}" if i >= 0 else m[0]


ps = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, errors="replace").stdout
for line in ps.splitlines():
    f = line.strip('"').split('","')
    if not f[0].startswith("winlinux"):
        continue
    print(f"=== {f[0]} {f[1]}", flush=True)
    try:
        cmd = [kits, "-pv", "-p", f[1], "-c", "!peb;~*k 22;q"]
        t = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=40).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        print(e)
        continue
    for l in t.splitlines():
        if "CommandLine:" in l:
            print(l.strip()[:400])
        elif re.match(r"^[. #]*\s*\d+\s+Id:", l):
            print("--", l.strip()[:60])
        elif re.match(r"^[0-9a-f]{8}`[0-9a-f]{8} ", l) or re.match(r"^[0-9a-f]{2} [0-9a-f]{8}`", l):
            l = l.split(" : ")[-1] if " : " in l else l.split(" ")[-1]
            l = re.sub(r"(winlinux_dockerd|winlinux)\+0x([0-9a-f]+)", name, l)
            print("  ", re.sub(r"<(impl )?|>|::h[0-9a-f]{16}", "", l)[:110])
