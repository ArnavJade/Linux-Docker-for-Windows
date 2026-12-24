# Finding the cause faster, with little GitHub

Written 2026-12-24 (session 15) at the user's request. It holds experiments, not finished tools: each has a question, a way to
tell whether it worked, and a **status**. Change the status here when one has been tried, also when it failed.

**What the user asked for**
1. All images are to run; performance comes later.
2. No guessing from a failed image to its cause: the tools must show the cause.
3. Record the Linux side **once** and compare every Windows run with it.
4. Little GitHub Actions: never all of the nearly 150 images there.

## 1. Where the time goes (measured)

| | |
|---|---|
| Workflow runs on 2026-12-24 | 120 |
| One full push (`40b7b2a`) | 24 jobs, 114 minutes of runners; 71 of them the sweep, two of its seven jobs only to ask Linux again |
| The push after it (`7b0abb8`) | broke about 58 images and most LTP tests with **one** mistake; GitHub needed 23 jobs and over 90 minutes to say so |
| The same mistake, found here | 33 seconds, no Windows: `corpus.rs`, once it checked the right thing (F137) |

So more images are not what is missing. The mistakes have to be caught before the push, and a failure has to say why.

Of the 13 images that failed at `40b7b2a`:

| Cause | Images | What would have named it |
|---|---|---|
| The rewriter took data for code (F134) | jellyfin, powershell, dotnetsdk, aspnet, haskell, pandoc, kong | E1, without Windows |
| A `VOLUME` directory was not made (F136) | uptimekuma, syncthing | E3: the first call with another result |
| `chown /dev/stdout` refused (F136) | envoy | E3: the same |
| MAP_POPULATE of 10 GB (F135) | etcd | E3: the call that never returns |
| Not known | scylla, unbound | E3 is to show it |

## 2. The new way of working

    change -> local checks (E1, E2) -> batch -> a few images on Windows (E6)
                                                     | one fails
                                                     v
               trace on Windows, compared with the recorded Linux trace (E3)
                                                     |
                                                     v
        first difference = the cause -> small fixture that shows it -> fix -> next batch

Rules:
- **No fix without a named cause**: the call, its arguments, what Linux answered and what we answered. If the trace does not show it, make the trace better first.
- **Each cause becomes a fixture** (`tests/fixtures/`), checked on real Linux. The image is then not needed to keep it fixed.
- **Group before fixing**: failures with the same first difference are one bug.
- An image runs again only if something changed that it uses.

## 3. Experiments

### E1. Check the rewriter against real programs, here
*Question:* can mistakes of the rewriter be found without Windows? **Status: works.**
`crates/engine-cpu/tests/corpus.rs` plans the patches of 9240 programs and libraries out of 31 images in 33 s. It says which system calls are missed, and
(since F137) which patches begin inside an instruction. With the mistake of `7b0abb8` put back it reports 50 such places, without it none. As a second opinion,
1,315,971 patches were compared with `objdump`: all on a boundary (22 files over 60 MB left out).
`bash scripts/corpus.sh [IMAGE...]` unpacks images and checks them (5 images, 2353 files: 26 s with the pull). Run it before every push that touches `crates/engine-cpu`.
Look at each place it calls "missed" with `objdump`: so far all were data, or the distance of a jump (`e9 0f 05 00 00`). "torn" is always a mistake.

### E2. Which system calls do the images use, and do we have them?
*Question:* how much can be found by comparing lists, without running anything on Windows? **Status: not started** (needs E3's recordings).
From the recordings: every (call, option, ioctl, socket option, `/proc` file) with the images that use it. Against that, what `sys.rs` answers with ENOSYS or EINVAL.
The most used gaps come first; one fix may help many images, also ones we never tested.
*Worked if* it names at least one real gap that no image test has shown.

### E3. Record Linux once, compare every Windows run
*Question:* does the first difference between two traces name the cause? **Status: not started; this is the main bet.**

What exists already: `tests/sweep-linux.tsv` has the Linux result, exit code and time of all 149 tests (148 passed at `40b7b2a`; the test of `gradle` was wrong and
is corrected). **Those need not run on Linux again.** But GitHub kept neither the output nor any system calls: only 62 output logs are left, in the container of
session 15. So one recording is still needed. It runs in a cloud session's own Docker, not on GitHub.

1. `scripts/record.sh NAME...`: runs a test of `sweep.sh` in Docker with a static `strace -f -tt -y -s 128` in front of the command. Keeps the output, the exit code,
   the trace, and the **digest** of the image (tags like `nginx:latest` move on; Windows must then run the same digest).
2. Condense it: per process its program, parent and end; per call the name, decoded paths and flags, and the result. Times, addresses, pids and lengths of reads go.
   Measure the size with 5 images before choosing where to keep it (the repository if it is a few MB, else a release file).
3. `winlinux run --trace FILE`: the same form from our side. `--strace` is not enough: it prints four raw numbers for each call, without paths, and does not say
   which process is whose child.
4. `scripts/diverge.py LINUX WINDOWS`: pairs the processes by parent, program and order, walks each pair and prints
   - the first call with another result (success or not, or another errno), with some calls around it on both sides;
   - a call that never returned (a hang), or a process that ended in another way;
   - calls that only one side made.
   Expected differences (a list of its own, each with a reason) are left out.

*Worked if*, on the 13 images above with the exe of `40b7b2a`, it names the known cause of at least 8 of 11 within its first three lines, and shows something new for
scylla and unbound. *Drop it if* thread order makes the first difference mostly noise even when each thread is compared alone.
*Known limits:* a trace changes timing, so races can hide (F95). A program that does not go through a wrong call (F134: changed data) shows only later, as a strange end; that is
what E1 is for. A trace is written by our own engine about its own calls; it must not read other processes' memory (D159).

### E4. Run containers here, under Wine
*Question:* can simple images run without any Windows? **Status: begun, stopped on 2026-12-24 at the user's word. No container has run.**
Seen: images can be pulled from a registry on 127.0.0.1 and are downloaded; then it ended because Wine 9 has no private namespaces. For Wine together with
`WINLINUX_NO_SANDBOX=1` there is now a plain object directory in their place (D164). It compiles; **whether it gets any further was not seen.**
To go on: `docker run -d -p 127.0.0.1:5000:5000 registry:2`, push `alpine` there, then with `WINLINUX_ROOT` and `WINLINUX_NO_SANDBOX=1`:
`winlinux pull 127.0.0.1:5000/alpine:3.20` and `run ... echo hi`.
*Worked if* `alpine echo`, a shell pipeline (fork) and `python -c` run. *Drop it if* fork needs something that Wine lacks altogether.
A pass under Wine is no proof for Windows; it is a quick way to find crashes.

### E5. One report for each failure
*Question:* can a failed test bring its cause along? **Status: partly there** (`sweep-report.sh`: unimplemented calls, lines with errors, the end of the log).
To add: for a failed test, run it once more with `--trace` in the same job and put the output of E3 into the annotation. Then one GitHub run is enough for the cause.

### E6. A small budget for GitHub
**Status: in place** (`sweep.yml`, D165), the new workflow has not run yet.

| Step | Where | When |
|---|---|---|
| clippy, unit tests, corpus, fixtures on Linux | here | always |
| `[skip ci]` in the message | no run at all | documents, work in progress |
| `[sweep: nginx mysql etcd]` | 1 Windows runner, at most 20 images | the images a batch is about, and 3 to 5 that must not break |
| `[gate: REGEX]` | 1 Windows runner | the steps a batch is about |
| a push with neither | gate, LTP, containerd: 15 jobs, about 40 minutes | when a batch is finished; not more than about one a day |

The workflow refuses more than 20 images and unknown names, and never asks Linux again. The two fixture workflows run only when fixtures changed.
A push looks only at its own commits: after one with `[skip ci]`, the next full run has to be asked for by a commit that touches `crates/`.

*A first set to guard against breaking things* (different C libraries, languages and servers): `ubuntu nginx mysql nodeapp pip javac dotnetsdk kong etcd syncthing envoy pandoc`.

## 4. Order

1. `[sweep: ...]` with the set above: confirms F134 to F137 on Windows. Nothing of them has been confirmed there yet, except for etcd, aspnet, pandoc and syncthing, which passed at `7b0abb8`.
2. E3, first for five images: small (alpine-like), a server, Java, scylla, unbound. Decide by the result whether to record all.
3. E2 from the recordings.
4. E5, then E4 if there is still a need.

What this cannot do: images that need a real Linux kernel (modules, eBPF, KVM, real mounts) will not run, however good the tools are. Passing all tests of `sweep.sh`
also says little about images that are not in it: one command each was tried.
