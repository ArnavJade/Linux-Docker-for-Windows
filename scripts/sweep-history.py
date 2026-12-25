#!/usr/bin/env python3
"""What each test of sweep.sh did last on Windows, from the logs of all sweeps on GitHub.

    python3 scripts/sweep-history.py            # reads logs (no runner is started), writes tests/sweep-windows.tsv

Needs `gh api` with a login. Logs that were read are kept in .harness/logs/sweeps. GitHub drops logs
after 90 days: what the table says of older runs stays."""
import json, os, re, subprocess

REPO = "repos/arnavjade/linux-docker-for-windows/actions"
KEEP = ".harness/logs/sweeps"
TABLE = "tests/sweep-windows.tsv"


def api(path):
    return subprocess.run(["gh", "api", path], capture_output=True, check=True).stdout


def runs():
    page = 1
    while got := json.loads(api(f"{REPO}/workflows/sweep.yml/runs?per_page=100&page={page}"))["workflow_runs"]:
        yield from (r for r in got if r["status"] == "completed" and r["conclusion"] != "skipped")
        page += 1


last, passed = {}, {}
if os.path.exists(TABLE):
    for line in open(TABLE):
        if not line.startswith("#"):
            name, result, commit, at, good = line.rstrip("\n").split("\t")
            last[name] = (result, commit, at)
            passed[name] = good
os.makedirs(KEEP, exist_ok=True)
for run in sorted(runs(), key=lambda r: r["created_at"]):
    commit, at = run["head_sha"][:7], run["created_at"][:16]
    for job in json.loads(api(f"{REPO}/runs/{run['id']}/jobs?per_page=100"))["jobs"]:
        if not job["name"].startswith("sweep") or job["conclusion"] == "skipped":
            continue
        log = f"{KEEP}/{job['id']}"
        if not os.path.exists(log):
            try:
                text = api(f"{REPO}/jobs/{job['id']}/logs")
            except subprocess.CalledProcessError:
                continue  # dropped by GitHub
            open(log, "wb").write(text)
        text = open(log, errors="replace").read()
        for result, name in re.findall(r"Z (PASS|FAIL) ([a-z0-9]+) rc=", text):
            if name not in last or last[name][2] <= at:
                last[name] = (result, commit, at)
            if result == "PASS" and passed.get(name, "-") == "-":
                passed[name] = commit

table = re.search(r"<<'T'\n(.*?)\nT\n", open("scripts/sweep.sh").read(), re.S)[1]
names = [line.split("|")[0] for line in table.split("\n") if "|" in line]
with open(TABLE, "w") as f:
    f.write("# test\tlast result on Windows\tat commit\twhen (UTC)\tfirst passed at; written by scripts/sweep-history.py\n")
    for n in sorted(names):
        f.write("\t".join([n, *last.get(n, ("never run", "-", "-")), passed.get(n, "-")]) + "\n")
for what, those in [
    ("passed last time", [n for n in names if last.get(n, "-")[0] == "PASS"]),
    ("failed last time, passed before", [n for n in names if last.get(n, "-")[0] == "FAIL" and passed.get(n, "-") != "-"]),
    ("ran and never passed", [n for n in names if n in last and last[n][0] == "FAIL" and passed.get(n, "-") == "-"]),
    ("never run", [n for n in names if last.get(n, ("never run",))[0] == "never run"]),
]:
    print(f"{len(those)} {what}" + ("" if what.startswith("passed") else ": " + " ".join(those)))
