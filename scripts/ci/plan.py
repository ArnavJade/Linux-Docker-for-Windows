#!/usr/bin/env python3
"""What does this run of .github/workflows/ci.yml have to do? (docs/PIPELINE.md §3.1)

A push to main: level 2. A push to another branch: level 1. In the message of the last commit:
    [level: 1|2]       this level
    [gate: REGEX]      only these steps of the gate       } alone: nothing else;
    [sweep: NAMES]     only these images                  } with [level: ...]: also, or first
    [trace]            compares images that pass with Linux too
By hand (workflow_dispatch) the inputs `level` and `names` say it. Prints NAME=VALUE for GITHUB_OUTPUT; with --test, tests itself."""
import json, os, re, subprocess, sys

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
sys.path.insert(0, "scripts/ci")
import affected

MOST = 20  # images in a run, the user's rule


def plan(message, event, ref, level="", names="", since=lambda: affected.ALL, files=()):
    def tag(t):
        return (re.search(r"\[" + t + r": ([^\]]+)\]", message) or [None, ""])[1]

    gate, sweep = "", names.split()
    if event != "workflow_dispatch":
        level, gate, sweep = tag("level"), tag("gate"), tag("sweep").split()
        if not level:
            level = "2" if ref == "refs/heads/main" else "0" if gate or sweep else "1"
    elif not level:
        level = "0" if sweep else "2"
    try:  # a `]` ends the tag: a set of letters cannot be used
        re.compile(gate)
    except re.error as e:
        sys.exit(f"[gate: {gate}]: {e}")
    level = int(level)
    if level not in (0, 1, 2):
        sys.exit(f"no level {level}")
    have = {l.split("|")[0] for l in open("scripts/ci/sweep.sh") if re.match(r"[a-z0-9]+\|\d+\|", l)}
    if wrong := [n for n in sweep if n not in have]:
        sys.exit(f"no such test in sweep.sh: {' '.join(wrong)}")
    if len(set(sweep)) > MOST:
        sys.exit(f"{len(set(sweep))} images, at most {MOST} in a run")
    if level:  # level 1: the guards and what the change concerns; level 2: the core set, stalest first
        sweep = affected.pick(MOST, since() if level == 1 else affected.ALL, sweep, guards=level == 1)
    docker = level == 2 or any(f.startswith("crates/docker-api/") for f in files)
    shim = level == 2 or any(f.startswith("crates/containerd-shim/") for f in files)
    return {
        "level": level,
        "gate": json.dumps(bool(level or gate)),
        "gate_only": gate if not level else "",
        "gate_docker": json.dumps(docker),  # the steps with dockerd: minutes, so at level 1 only if it changed
        "names": " ".join(sweep),
        "shards": json.dumps([] if not sweep else [0] if len(sweep) <= 8 else [0, 1]),
        "of": 1 if len(sweep) <= 8 else 2,
        "containerd": json.dumps(bool(level and shim)),
        "ltp": json.dumps(level == 2),
        "trace": "1" if "[trace]" in message else "",
    }


def test():
    b, guards = "refs/heads/claude/x", affected.listed("tests/guard-set.txt")
    p = plan("fix: x", "push", b, since=lambda: {"nginx", "fixture:net"})
    assert p["level"] == 1 and p["gate"] == "true" and p["ltp"] == p["containerd"] == "false" and p["gate_docker"] == "false"
    assert p["names"].split()[:12] == guards and len(p["names"].split()) <= 13
    p = plan("fix: x", "push", b)
    assert len(p["names"].split()) == MOST and p["shards"] == "[0, 1]"
    p = plan("fix: x", "push", "refs/heads/main")
    assert p["level"] == 2 and p["ltp"] == p["containerd"] == p["gate_docker"] == "true" and len(p["names"].split()) == MOST
    p = plan("fix\n\n[sweep: nginx mysql]", "push", b)
    assert (p["level"], p["gate"], p["names"], p["shards"], p["of"]) == (0, "false", "nginx mysql", "[0]", 1)
    p = plan("x [gate: s3-inet|s5-.*]", "push", b)
    assert (p["gate"], p["gate_only"], p["shards"]) == ("true", "s3-inet|s5-.*", "[]")
    p = plan("x [level: 1] [sweep: crac]", "push", b)
    assert p["level"] == 1 and p["names"].split()[0] == "crac" and p["names"].split()[1:13] == guards
    assert plan("x [level: 2]", "push", b)["ltp"] == "true"
    assert plan("", "workflow_dispatch", b, "", "nginx")["level"] == 0 and plan("", "workflow_dispatch", b)["level"] == 2
    assert plan("x", "push", b, files=["crates/docker-api/src/api.rs"])["gate_docker"] == "true"
    for bad in ("[sweep: nginx nosuch]", "[gate: ^(unit-tests$|s[34]-)]", "[level: 3]", "[sweep: " + " ".join(sorted(t for t in affected.status())[:21]) + "]"):
        try:
            plan(bad, "push", b)
        except SystemExit:
            continue
        raise AssertionError(bad)
    print("plan.py ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--test"]:
        sys.exit(test())
    try:  # what is on this branch and not in main
        base = affected.git("merge-base", "origin/main", "HEAD").strip()
    except subprocess.CalledProcessError:
        base = ""
    changed = ["crates/docker-api/", "crates/containerd-shim/"]
    if base:
        commits = affected.git("log", "--format=%H", f"{base}..HEAD", "--", *affected.ENGINE).split()
        changed = [f for c in commits if not affected.only_comments(c) for f in affected.git("show", "--format=", "--name-only", c).split()]
    e = os.environ.get
    for k, v in plan(e("MESSAGE", ""), e("EVENT", "push"), e("REF", ""), e("LEVEL", ""), e("NAMES", ""),
                     lambda: affected.since(base) if base else affected.ALL, changed).items():
        print(f"{k}={v}")
