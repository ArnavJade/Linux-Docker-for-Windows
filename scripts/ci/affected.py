#!/usr/bin/env python3
"""Who uses a system call? The recorded images and the fixtures (docs/PIPELINE.md §3.3).

    affected.py CALL...              the images and fixtures whose Linux recording has one of these calls
    affected.py /proc/N/cmdline      ... opens this file of a process (its own or another); in `Calls:` too
    affected.py --since COMMIT       those that the engine commits after COMMIT concern
    affected.py --pick N [--since COMMIT | CALL...]    N images for a run: the guards, then those concerned, stalest first

A commit says which calls it concerns in its last lines: `Calls: socketpair, bind`, `Calls: all` or `Calls: none`. Without that line it
concerns all, unless only comments changed. `Calls-of: COMMIT none` in a later commit puts that right for an earlier one.

"all" is also the answer for calls that recordings leave out because they depend on time. A list is a lower bound: a recording has one
command of an image, without calls that never returned, and tests without a recording are not in it."""
import collections, functools, glob, gzip, importlib.util, json, os, re, subprocess, sys

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
ENGINE = ["crates", "vendor", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ":(exclude,glob)crates/*/tests/**"]
ALL = None  # "it may concern any test"


def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout


def noise():
    s = importlib.util.spec_from_file_location("diverge", "scripts/debug/diverge.py")
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return set(m.NOISE) | {"exit", "exit_group"}


def known():
    t = open("crates/engine-abi/src/sysno.rs").read()
    return set(re.findall(r"[a-z][a-z0-9_]+", " ".join(re.findall(r'"([^"]*)"', t)).replace("\\\n", " ")))


@functools.cache
def users():
    """call -> tests; images by name, fixtures as fixture:NAME"""
    u = collections.defaultdict(set)
    for f in glob.glob("tests/truth/images/*.gz"):
        for k, _ in json.load(gzip.open(f))["calls"]:
            u[k[0]].add(os.path.basename(f)[:-3])
            for path in k[1]:
                if path.startswith("/proc/"):
                    u[re.sub(r"^/proc/(self|\d+)(/task/\d+)?/", "/proc/N/", path)].add(os.path.basename(f)[:-3])
    for f in glob.glob("tests/truth/fixtures/*"):
        m = re.search(r"^calls: (.*)$", open(f).read(), re.M)
        for c in m[1].split() if m else []:
            u[c].add("fixture:" + os.path.basename(f))
    return u


def concerned(calls):
    """The tests that use one of the calls or files, or ALL."""
    calls = set(calls)
    if files := {c for c in calls if c.startswith("/proc/")}:
        tests = set().union(*(users()[c] for c in files))
        for f in glob.glob("tests/fixtures/*.rs"):
            if any(c.rsplit("/", 1)[1] in open(f, encoding="utf-8").read() for c in files):
                tests.add("fixture:" + os.path.basename(f)[:-3])
        rest = concerned(calls - files) if calls - files else set()
        return ALL if rest is ALL else tests | rest
    if calls == {"none"}:
        return set()
    if "all" in calls:
        return ALL
    if wrong := calls - known():  # a typing error must not mean "nobody"
        sys.exit(f"no such system call: {' '.join(sorted(wrong))}")
    if calls & noise():
        return ALL
    return set().union(*(users()[c] for c in calls))


def only_comments(commit):
    for l in git("show", "--format=", "-U0", "-M", commit, "--", *ENGINE).split("\n"):
        if re.match(r"[-+](?![-+]{2} )", l) and not re.match(r"[-+]\s*(//|#(?!\[)|$)", l):
            return False
    return True


def words(s):
    return re.findall(r"/proc/[\w/]+|[a-z0-9_]+", s)


@functools.cache
def since(commit):
    """The tests that the engine's commits after `commit` concern, or ALL."""
    try:
        log = git("log", "--format=%H%x00%B%x01", f"{commit}..HEAD").split("\x01")
        engine = set(git("log", "--format=%H", f"{commit}..HEAD", "--", *ENGINE).split())
    except subprocess.CalledProcessError:
        return ALL  # not in this clone
    said, bodies = {}, {}
    for e in log:
        if "\0" in e:
            h, body = e.strip().split("\0")
            bodies[h] = body
            for m in re.finditer(r"^Calls-of: ([0-9a-f]{7,40}) (.*)$", body, re.M):
                said[m[1]] = m[2]
    out = set()
    for h in engine:
        m = re.search(r"^Calls: (.*)$", bodies[h], re.M)
        later = [v for k, v in said.items() if h.startswith(k)]
        calls = words(later[0]) if later else words(m[1]) if m else ["none"] if only_comments(h) else ["all"]
        got = concerned(calls)
        if got is ALL:
            return ALL
        out |= got
    return out


def listed(path):
    return [l.split()[0] for l in open(path) if l.strip() and not l.startswith("#")]


def status():
    """image -> (result, when)"""
    rows = (l.rstrip("\n").split("\t") for l in open("tests/status.tsv") if not l.startswith("#"))
    return {r[1]: (r[2], r[4]) for r in rows if r[0] == "image"}


def pick(n, tests, first=(), guards=True):
    """`first`, the guards, then images that passed last time and are concerned: those of the core set first, stalest first."""
    st, core = status(), listed("tests/core-set.txt")
    limit = {l.split("|")[0]: int(l.split("|")[1]) for l in open("scripts/ci/sweep.sh") if re.match(r"[a-z0-9]+\|\d+\|", l)}
    out = list(dict.fromkeys(list(first) + (listed("tests/guard-set.txt") if guards else [])))
    more = [t for t, (result, _) in st.items() if result == "PASS" and limit.get(t, 999) <= 200 and (tests is ALL or t in tests)]
    more.sort(key=lambda t: (t not in core, st[t][1], t))
    return (out + [t for t in more if t not in out])[:n]


if __name__ == "__main__":
    a, n = sys.argv[1:], 0
    if a[:1] == ["--pick"]:
        n, a = int(a[1]), a[2:]
    if not a or a[0].startswith("-h"):
        sys.exit(__doc__)
    tests = since(a[1]) if a[0] == "--since" else concerned(a)
    if n:
        print(*pick(n, tests))
    elif tests is ALL:
        print("all: this may concern any test")
    else:
        f = sorted(t[8:] for t in tests if t.startswith("fixture:"))
        i = sorted(t for t in tests if not t.startswith("fixture:"))
        print(f"{len(i)} images:", *i, f"\n{len(f)} fixtures:", *f)
