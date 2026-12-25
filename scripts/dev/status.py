#!/usr/bin/env python3
"""tests/status.tsv: what each test did last on Windows, at which commit, and whether that still says something.

    status.py                reads the runs on GitHub that are newer than the table (no runner is started) and writes it
    status.py RUN_ID...      reads these
    status.py --stale        only looks again at what the engine's commits concern
    status.py --sum          counts

Needs `gh api` with a login and the history of the branch. A result is stale once an engine commit after it concerns the
test (scripts/ci/affected.py). GitHub drops logs after 90 days: what the table says of older runs stays."""
import collections, json, os, re, subprocess, sys

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
sys.path.insert(0, "scripts/ci")
import affected

REPO = "repos/arnavjade/linux-docker-for-windows/actions"
KEEP, TABLE = ".harness/logs/runs", "tests/status.tsv"
HEAD = "# suite\ttest\tlast result on Windows\tat commit\twhen (UTC)\tfirst passed at\tstale; written by scripts/dev/status.py\n"
FLOWS = {"ci", "gate", "conformance", "sweep"}
Row = collections.namedtuple("Row", "result commit when first")


def api(path):
    return subprocess.run(["gh", "api", path], capture_output=True, check=True).stdout


def read():
    rows = {}
    for l in open(TABLE):
        if not l.startswith("#"):
            suite, test, *r = l.rstrip("\n").split("\t")
            rows[suite, test] = Row(*r[:4])
    return rows


IMAGES = re.findall(r"^([a-z0-9]+)\|\d+\|", open("scripts/ci/sweep.sh").read(), re.M)


def results(log):
    """(suite, test, result) of a job's log"""
    for l in log.split("\n"):
        l = re.sub(r"^\S+Z ", "", l.rstrip("\r"))
        if m := re.match(r"(PASS|FAIL|PULL-FAIL) ([a-z0-9]+)( rc=| |$)", l):
            if m[2] in IMAGES:
                yield "image", m[2], m[1]
        elif m := re.match(r"(ok|FAIL|HANG) +([a-z0-9][\w.-]*) (\(|--)", l):
            yield "gate", m[2], "PASS" if m[1] == "ok" else m[1]
        elif m := re.match(r"RESULT ltp (\S+) ([A-Z]+)", l):
            yield "ltp", m[1], m[2]


def runs(ids, newest):
    if ids:
        yield from (json.loads(api(f"{REPO}/runs/{i}")) for i in ids)
        return
    page = 1
    while got := json.loads(api(f"{REPO}/runs?per_page=100&page={page}"))["workflow_runs"]:
        yield from (r for r in got if r["name"] in FLOWS and r["status"] == "completed" and r["created_at"][:16] > newest)
        if got[-1]["created_at"][:16] <= newest:
            return
        page += 1


def update(rows, ids):
    os.makedirs(KEEP, exist_ok=True)
    newest = max((r.when for r in rows.values()), default="")
    for run in sorted(runs(ids, newest), key=lambda r: r["created_at"]):
        commit, when = run["head_sha"][:7], run["created_at"][:16]
        for job in json.loads(api(f"{REPO}/runs/{run['id']}/jobs?per_page=100"))["jobs"]:
            if job["conclusion"] in ("skipped", "cancelled"):
                continue
            log = f"{KEEP}/{job['id']}"
            if not os.path.exists(log):
                try:
                    open(log, "wb").write(api(f"{REPO}/jobs/{job['id']}/logs"))
                except subprocess.CalledProcessError:
                    os.path.exists(log) and os.unlink(log)
                    continue  # dropped by GitHub
            for suite, test, result in results(open(log, errors="replace").read()):
                old = rows.get((suite, test), Row("never run", "-", "-", "-"))
                if result == "PULL-FAIL" or old.when != "-" and old.when > when:
                    continue
                first = commit if result == "PASS" and old.first == "-" else old.first
                rows[suite, test] = Row(result, commit, when, first)


def write(rows):
    for n in IMAGES:
        rows.setdefault(("image", n), Row("never run", "-", "-", "-"))
    with open(TABLE, "w", newline="\n") as f:
        f.write(HEAD)
        for (suite, test), r in sorted(rows.items()):
            stale = "-"
            if r.commit != "-":
                hit = affected.since(r.commit)
                name = test
                if suite == "gate":  # a step is stale with any engine commit, but for fixtures, whose calls are known
                    m = re.fullmatch(r"s\d-(.*)-fixture", test)
                    name = "fixture:" + m[1].replace("-", "_") if m else None
                known = suite != "ltp" and name and (suite == "image" and os.path.exists(f"tests/truth/images/{name}.gz")
                                                     or os.path.exists(f"tests/truth/fixtures/{(name or '')[8:]}") and suite == "gate")
                stale = "stale" if hit is affected.ALL or hit and (not known or name in hit) else "fresh"
            f.write("\t".join([suite, test, *r, stale]) + "\n")


def total():
    n = collections.Counter()
    for l in open(TABLE):
        if not l.startswith("#"):
            suite, _, result, _, _, _, stale = l.rstrip("\n").split("\t")
            n[suite, f"{result}, {stale}" if stale != "-" else result] += 1
            n[suite, "all"] += 1
    for (suite, what), k in sorted(n.items()):
        print(f"{suite}\t{what}\t{k}\t{100 * k / n[suite, 'all']:.0f} %")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["-h"]:
        sys.exit(__doc__)
    if a != ["--sum"]:
        rows = read()
        if a != ["--stale"]:
            update(rows, a)
        write(rows)
    total()
