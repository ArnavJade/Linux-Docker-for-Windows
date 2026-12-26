#!/usr/bin/env python3
"""What real Linux does, asked once and kept in tests/truth (docs/PIPELINE.md §3.2).

    truth.py check [SUITE...]          names what has no stored result for its present input; exit 1 if there is any
    truth.py record [SUITE] [NAME...]  asks Linux (Docker here) what is missing; what is NAMEd in any case
    truth.py export                    prints new files of tests/truth, for the log of a runner on GitHub
    truth.py import RUN_ID             fetches them from there (needs `gh api` with a login)
    truth.py engine [SUITE] [NAME...]  runs them in our engine here, under Wine (scripts/dev/wine.sh), side by side

SUITE: fixtures, fixtures-arm64 (tests/fixtures/*.rs), ltp. The key of a result is a hash of everything that decides
it. Same key: Linux is not asked again. Kernel, date and calls are for the reader and not part of it."""
import base64, datetime, glob, hashlib, io, os, platform, re, shutil, subprocess, sys, tarfile

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
TRUTH = "tests/truth"
ALPINE = "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
OPEN = ["--security-opt", "seccomp=unconfined"]  # Docker's own filter hides what the kernel does
# How a fixture is run: Docker's options, the path it lies at, its arguments, a pattern for its output, its exit code
USUAL = (OPEN + ["--tmpfs", "/q:size=1m"], "/f/{0}", [], "^{0} OK$", 0)
OTHER = {
    "hello": (OPEN, "/hello", ["x"], "^sum=4999950000$", 0),
    "sys_basic": (OPEN + ["-e", "SB_VAR=x=1"], "/sys_basic", ["arg1"], "^sys_basic OK$", 7),
    "threads": USUAL[:4] + (5,),
    "signals": USUAL[:4] + (7,),
    "conform@profile": ([], "/conform", ["profile"], "^conform OK$", 0),
}
LTP_RUN = "docker run --rm --security-opt seccomp=unconfined"
MARK = "=== tests/truth, tar.gz, base64 ==="


def text(path):
    return open(path, encoding="utf-8", newline="").read().replace("\r\n", "\n")


def digest(*parts):
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def rust():
    return re.search(r'^channel = "([0-9.]+)', text("rust-toolchain.toml"), re.M)[1]


def target(suite):
    return ("aarch64" if suite.endswith("arm64") else "x86_64") + "-unknown-linux-musl"


def names(suite):
    if suite == "ltp":
        return ["ltp"]
    if suite == "fixtures-arm64":  # the list is where they are built
        s = text("scripts/dev/build-fixtures.ps1")
        return re.findall(r"'([a-z0-9_]+)'", s[s.index("$arm =") : s.index("$sources = $sources")])
    return sorted([os.path.basename(f)[:-3] for f in glob.glob("tests/fixtures/*.rs")] + [n for n in OTHER if "@" in n])


def how(name):
    docker, path, args, want, code = OTHER.get(name, USUAL)
    return docker, path.format(name), args, want.format(name), code


def key(suite, name):
    if suite == "ltp":  # without comments and empty lines: they change no result
        code = ["\n".join(l for l in text(f).split("\n") if l.strip() and not re.match(r"\s*#", l))
                for f in ("tests/conformance/ltp.Dockerfile", "scripts/ci/conformance.sh")]
        return digest("1", *code, LTP_RUN)
    return digest("1", text(f"tests/fixtures/{name.split('@')[0]}.rs"), rust(), target(suite),
                  text("tests/fixtures/rustc.flags"), ALPINE, repr(how(name)))


def place(suite, name):
    return f"{TRUTH}/ltp/key" if suite == "ltp" else f"{TRUTH}/{suite}/{name}"


def stored(suite, name):
    """The head of a stored result, or nothing."""
    try:
        head = text(place(suite, name)).split("\n--\n")[0]
    except FileNotFoundError:
        return {}
    return dict(l.split(": ", 1) for l in head.split("\n") if ": " in l)


def check(suites):
    bad = []
    for s in suites:
        for n in names(s):
            have = stored(s, n).get("key")
            if have != key(s, n):
                bad.append(f"{s} {n}: " + ("its input has changed" if have else "never recorded"))
        if s == "ltp":
            passed = {l.split()[0] for l in text(f"{TRUTH}/ltp/results.txt").split("\n") if l.endswith(" PASS")}
            bad += [f"ltp {n}: pinned in tests/conformance/ltp.txt, but does not pass on Linux"
                    for n in text("tests/conformance/ltp.txt").split() if n not in passed]
        else:
            bad += [f"{s} {n}: a result without a fixture" for n in map(os.path.basename, glob.glob(f"{TRUTH}/{s}/*")) if n not in names(s)]
    for b in bad:
        print(b)
    print(f"{len(bad)} without Linux truth" if bad else "Linux truth is there for all of " + ", ".join(suites))
    return bad


def run(cmd, limit):
    """A container's exit code and output. A fixture is pid 1 and ignores a plain SIGTERM: remove the container."""
    box = f"truth-{os.getpid()}"
    try:
        r = subprocess.run(["docker", "run", "--rm", "--name", box] + cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=limit)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        return -1, (e.stdout or b"").decode(errors="replace"), f"still ran after {limit} s"
    finally:
        subprocess.run(["docker", "rm", "-f", box], capture_output=True)


def strace():
    """strace with its loader and libraries, for an image that has none."""
    d = os.path.abspath("target/strace")
    exe = shutil.which("strace")
    if not exe:
        return None
    os.makedirs(d, exist_ok=True)
    libs = re.findall(r"(/\S+)", subprocess.run(["ldd", exe], capture_output=True, text=True).stdout)
    for f in [exe] + libs:
        shutil.copy(f, d)
    loader = next(os.path.basename(f) for f in libs if "/ld-linux" in f)
    return ["-v", f"{d}:/.st:ro", "--cap-add", "SYS_PTRACE", "--entrypoint", f"/.st/{loader}"], ["--library-path", "/.st", "/.st/strace"]


def record_fixture(suite, name):
    docker, path, args, want, code = how(name)
    k = key(suite, name)
    d = os.path.abspath(f"target/truth/{k[:16]}")  # one folder a key: never an old program
    exe = f"{d}/{name.split('@')[0]}"
    if not os.path.exists(exe):
        os.makedirs(d, exist_ok=True)
        subprocess.run(["rustc", "--target", target(suite)] + text("tests/fixtures/rustc.flags").split()
                       + [f"tests/fixtures/{name.split('@')[0]}.rs", "-o", exe], check=True, env=dict(os.environ, RUSTUP_TOOLCHAIN=rust()))
    mount = ["-v", f"{exe}:{path}:ro"]
    rc, out, err = run(docker + mount + [ALPINE, path] + args, 60)
    if rc != code or not re.search(want, out, re.M):
        print(f"FAIL {name} (exit {rc}, wanted {code})", *(out + err).strip().split("\n")[-6:], sep="\n  ")
        return False
    calls = []
    if t := strace():
        o = os.path.abspath("target/truth/out")
        shutil.rmtree(o, ignore_errors=True)
        os.makedirs(o)
        run(docker + mount + t[0] + ["-v", f"{o}:/.out", ALPINE] + t[1] + ["-f", "-o", "/.out/t", path] + args, 30)
        if os.path.exists(f"{o}/t"):
            calls = sorted(set(re.findall(r"^\d+ +([a-z0-9_]+)\(", open(f"{o}/t", errors="replace").read(), re.M)))
    os.makedirs(f"{TRUTH}/{suite}", exist_ok=True)
    with open(place(suite, name), "w", newline="\n") as f:
        f.write(f"key: {k}\nexit: {rc}\nkernel: {platform.release()}\ndate: {datetime.date.today()}\ncalls: {' '.join(calls)}\n--\n{out}")
    print(f"ok   {name}")
    return True


def record_ltp():
    """Also leaves the image in ref/ltp.tar; the workflow keeps ref/ in a cache under the name that is written down here."""
    k = key("ltp", "ltp")
    subprocess.run("docker build -t ltp - < tests/conformance/ltp.Dockerfile", shell=True, check=True)
    shutil.rmtree("ref", ignore_errors=True)
    subprocess.run(["bash", "scripts/ci/conformance.sh", "ref", "ltp"], check=True, env=dict(os.environ, RUN=LTP_RUN, J="4"))
    subprocess.run(["docker", "save", "ltp", "-o", "ref/ltp.tar"], check=True)
    shutil.rmtree(f"{TRUTH}/ltp/log", ignore_errors=True)
    shutil.copytree("ref/log", f"{TRUTH}/ltp/log")
    shutil.copy("ref/results.txt", f"{TRUTH}/ltp/results.txt")
    with open(place("ltp", "ltp"), "w", newline="\n") as f:
        f.write(f"key: {k}\ncache: ltp-{k}\nkernel: {platform.release()}\ndate: {datetime.date.today()}\n")
    return True


def record(suite, wanted):
    if unknown := set(wanted) - set(names(suite)):
        sys.exit(f"no such test: {' '.join(sorted(unknown))}")
    todo = [n for n in names(suite) if n in wanted or not wanted and stored(suite, n).get("key") != key(suite, n)]
    if not todo:
        print(f"{suite}: nothing is missing, Linux is not asked")
    return all([record_ltp() if suite == "ltp" else record_fixture(suite, n) for n in todo])


def export():
    new = subprocess.run(["git", "ls-files", "-mo", "--exclude-standard", TRUTH], capture_output=True, text=True, check=True).stdout.split()
    new = [f for f in new if os.path.exists(f)]
    if new:
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w:gz") as t:
            for f in new:
                t.add(f)
        print(MARK, *re.findall(".{1,180}", base64.b64encode(b.getvalue()).decode()), MARK, sep="\n")


def fetch(run_id):
    api = lambda p: subprocess.run(["gh", "api", f"repos/arnavjade/linux-docker-for-windows/actions/{p}"], capture_output=True, text=True, check=True).stdout
    for job in re.findall(r"^\d+$", subprocess.run(["gh", "api", f"repos/arnavjade/linux-docker-for-windows/actions/runs/{run_id}/jobs?per_page=100",
                          "-q", ".jobs[].id"], capture_output=True, text=True, check=True).stdout, re.M):
        lines = [re.sub(r"^\S+Z ", "", l) for l in api(f"jobs/{job}/logs").split("\n")]
        at = [i for i, l in enumerate(lines) if l.strip() == MARK]
        if len(at) < 2:
            continue
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode("".join(lines[at[0] + 1 : at[1]])))) as t:
            for m in t.getmembers():
                if not m.isfile() or not m.name.startswith(TRUTH + "/") or ".." in m.name:
                    sys.exit(f"not a result: {m.name}")
                t.extract(m, ".", filter="data")
                print(m.name)


def engine(suite, wanted):
    """Wine is not Windows: tests/truth/wine.txt has what is known to fail in it. A name not in there that fails is news."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    arm = suite.endswith("arm64")
    out_dir = f"target/{suite}"
    os.makedirs(out_dir, exist_ok=True)
    known = dict(l.split(" ", 1) for l in text(f"{TRUTH}/wine.txt").splitlines() if l and l[0] != "#")

    def one(name):
        docker, path, args, want, code = how(name)
        args = args and [path, *args]
        src, short = name.split("@")[0], suite.replace("fixtures", "f") + "/" + name
        exe = "/".join([out_dir, *name.split("@")[1:], src])  # it lies in the container under the name of its file
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        flags = text("tests/fixtures/rustc.flags").split()
        subprocess.run(["rustc", "--target", target(suite), *flags, f"tests/fixtures/{src}.rs", "-o", exe],
                       check=True, env={**os.environ, "RUSTUP_TOOLCHAIN": rust()})
        elf = "Z:" + os.path.abspath(exe).replace("/", "\\")
        cmd = ["scripts/dev/wine.sh", "run", *docker, *(["--platform", "linux/arm64"] if arm else []),
               "--host-elf", elf, "localhost:5055/alpine:3.20", *args]
        start = datetime.datetime.now()
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        out = r.stdout.decode(errors="replace").replace("\r", "")
        open(f"{out_dir}/{name}.out", "w").write(out)
        good = r.returncode == code and re.search(want, out, re.M)
        last = [l for l in out.splitlines() if l.strip() and "RUST_BACKTRACE" not in l][-3:]
        return short, good, (datetime.datetime.now() - start).seconds, f"exit {r.returncode}, not {code}: " + " | ".join(last)[:200]

    news = 0
    with ThreadPoolExecutor(int(os.environ.get("JOBS", 3))) as pool:
        for done in as_completed([pool.submit(one, n) for n in wanted or names(suite)]):
            name, good, secs, why = done.result()
            state = "ok" if good else "known" if name in known else "FAIL"
            news += state == "FAIL"
            print(f"{state:5} {name} {secs}s" + ("" if good else " " + why) + (" (is in wine.txt)" if good and name in known else ""), flush=True)
    return not news


SUITES = ["fixtures", "fixtures-arm64", "ltp"]
what, rest = (sys.argv[1:2] or ["-h"])[0], sys.argv[2:]
if what == "check" and set(rest) <= set(SUITES):
    sys.exit(1 if check(rest or SUITES) else 0)
elif what == "record":
    suite = rest.pop(0) if rest and rest[0] in SUITES else "fixtures"
    sys.exit(0 if record(suite, rest) else 1)
elif what == "engine":
    suite = rest.pop(0) if rest and rest[0] in SUITES[:2] else "fixtures"
    sys.exit(0 if engine(suite, rest) else 1)
elif what == "export":
    export()
elif what == "import" and len(rest) == 1:
    fetch(rest[0])
elif what == "cache":  # the name of the cache that holds the programs behind the stored results of LTP
    print(stored("ltp", "ltp")["cache"])
else:
    sys.exit(__doc__)
