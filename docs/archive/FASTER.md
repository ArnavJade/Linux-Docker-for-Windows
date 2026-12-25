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
| Mapping 32 TiB failed, then `fs/aio-nr` was missing (F138) | scylla | E3 named both |
| A UDP sender in the container was taken for the host (F139) | unbound | read from the log and the code; it has no recording |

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

Since 2026-12-25 it also prints `missed?` for bytes that stand like a system call without a number in sight (`cmp rax, -4095` behind them): with the
rewriter of before F161 that names 90 places in Free Pascal. 7,277 programs of 20 images: one such place and five `missed`, all of them offsets of jumps, so none is real.

### E2. What do the images use, and do we have it?
*Question:* how much can be found by comparing lists, without running anything on Windows? **Status: works.**
`python3 scripts/diverge.py --files tests/record/*.gz` lists the files of `/proc` and `/sys` that the recorded images (109 then) find on Linux. `tests/kernel-files.txt` keeps those that do not
depend on the machine, and the unit test `what_images_open` looks for each of them here (also under Wine). First use: 10 files were missing, one of them the reason why scylla ended.
Lines with a `-` are known gaps that no image is known to need (CPU caches: .NET and scylla read them and go on without).
The images use 194 different system calls; all are implemented. Compared by hand, their options for prctl, fcntl, ioctl and sockets are too, but for four that only give hints: `SIOCETHTOOL` (.NET), `ioctl 0x8954` (squid),
`F_SET_RW_HINT` (arango), `ARCH_REQ_XCOMP_PERM` (chroma, for AMX). So failures of *new* images will rarely be a missing call; expect wrong behaviour of one that exists.

### E3. Record Linux once, compare every Windows run
*Question:* does the first difference between two traces name the cause? **Status: works.** scylla: the first Windows run with it named the refused mapping of 32 TiB as item 5 of 10, the second
one led to the missing file. For aspnet, redisstack and mongo the programs of both sides pair up without a remainder. Tried before that with errors injected into runs on Linux (envoy, mysql, syncthing, nginx): the cause was item 1 in all four.

| Piece | What it does |
|---|---|
| `scripts/record.sh NAME...` | runs tests of `sweep.sh` in Docker under `strace`, condenses what passed into `tests/record/NAME.gz`; `list.tsv` has the image digest and date. `RMI=1` removes images again. `-o DIR` keeps the whole trace |
| `tests/record/` | **154 of the 197 tests, 13 MB. They need not run on Linux again**, unless a test in `sweep.sh` changes |
| `winlinux run --strace` | prints each call with paths, files, all arguments and the result, and which process and thread made it |
| `scripts/diverge.py LINUX OURS` | 1. calls with an outcome that the same call never had on Linux, 2. programs that end in another way (what they did last and said) or hang (what each thread is in and did before), 3. programs that ran on one side only |
| `winlinux: busy PID TID` (with `--strace`) | what no trace of calls shows: a thread that makes no call for 15 s and does not sleep says where it is, three times; so do the first two faults that the program handles itself, and the last one if it ends with an error. File and offset (add the segment's difference for objdump), code bytes, registers, callers |
| `WINLINUX_WARN=1` | the same for a fault that ends the program |

Not recorded: 43 tests. Containers of a cloud session have no internet (tests with `pip install`, `apk add`, ...), quay.io, Red Hat's registry and the layers of ghcr.io are blocked there, and nextcloud and redmine are too large (over 1 MB).
A machine with Docker and internet can add them with the same command.

*Limits.* It compares outcomes, not data: a wrong byte that was read shows only later. Items that come first are not always the cause: what a run of some seconds left behind on Linux
(`/root/.cassandra` exists) differs too; two runs of scylla on Linux differ in 5 calls. Tags move on: when the test runs `nginx:latest` of next month, programs may differ for that reason (compare the digest in `list.tsv`).
A trace changes timing, so races can hide (F95). It is written by our own engine about its own calls; it must not read other processes' memory (D159).

### E4. Run containers here, under Wine
*Question:* can simple images run without any Windows? **Status: begun, stopped on 2026-12-24 at the user's word. No container has run.**
Seen: images can be pulled from a registry on 127.0.0.1 and are downloaded; then it ended because Wine 9 has no private namespaces. For Wine together with
`WINLINUX_NO_SANDBOX=1` there is now a plain object directory in their place (D164). It compiles; **whether it gets any further was not seen.**
To go on: `docker run -d -p 127.0.0.1:5000:5000 registry:2`, push `alpine` there, then with `WINLINUX_ROOT` and `WINLINUX_NO_SANDBOX=1`:
`winlinux pull 127.0.0.1:5000/alpine:3.20` and `run ... echo hi`.
*Worked if* `alpine echo`, a shell pipeline (fork) and `python -c` run. *Drop it if* fork needs something that Wine lacks altogether.
A pass under Wine is no proof for Windows; it is a quick way to find crashes.

### E5. One report for each failure
*Question:* can a failed test bring its cause along? **Status: works** (in `sweep.sh`, both on Windows and here).
A test that fails and has a recording runs once more with `--strace`, for at most 120 s and 150,000 calls a process (`WINLINUX_STRACE_MAX`); the differences are in the annotation of the run.
`[trace]` in the commit message, next to `[sweep: ...]`, does that for tests that pass as well: a way to find what is wrong but not fatal.
The limits are there for a reason: scylla polls, and its first trace took 45 minutes of a runner and was lost.

### E6. A small budget for GitHub
**Status: works** (`sweep.yml`, D165): 12 images on one runner took 4.6 minutes, 4 with a trace of each 7.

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

1. The 43 tests without a recording, on a machine with internet.
2. New images, five to ten at a time: record here, one `[sweep: ...]` on Windows, read the differences, fix by group.
3. E4 only if there is still a need.

What this way gave on its first evening (2026-12-24/25): 48 new images in three groups, with one Windows runner for each run. What failed (jellyfin is an older test):

| Image | What the report said | Cause |
|---|---|---|
| sbcl | its own message, `mmap` with a wish and MAP_32BIT | F143 |
| crate | it published another port for each address | F144 |
| jellyfin | registers and callers at the crash: a type looked up by a number was not there | F145 |
| mssql | its own message (F142); the place of a fault that it handles itself, `mov rsp, [rcx]` with rcx from `gs:` (F146); the words *below* the stack pointer and the last calls before the first fault: a return to the right place, then a jump into memory that the program had just mapped, where our stubs had been (F151); then the call that failed only here, `bind` (F153) | passes since `87c125e` |
| mono | one thread in its own code for 60 s; not explained then. Later a crash report with the registers: an address that held `0F 0B` where `0F 05` had been | F147, F164 |

For mssql, `diverge.py` also shows what the thread with the first fault did before it (`first fault:`), and a fault prints what lies below its stack pointer. The first rounds on Windows were guesses; with these two, each of the last three failures named its cause in one round.
The first report of mssql and mono said too little each time. **It paid to make the report better before the next guess**: that is where `busy` and "what each thread is in" come from.

The next 41 images (2026-12-25), three Windows runs of 20, 20 and 11 names. All 41 but tcpdump (needs AF_PACKET) pass now, and each cause was in the first report:

| Image | What the report said | Cause |
|---|---|---|
| sshd | output on Linux, none here; the pty's name could not be opened in the child | F159 |
| valgrind, qemuuser | a fault that Linux has too, and what the program did after it | D176, F162 |
| acltar | `st_blocks` 200 instead of 8 | D179 |
| kaniko, bazel | their own message about certificates | D177 |
| pascal | `fork` returned 0xC0000005, a number of Windows | F161 |
| aerospike | its own message: 1024 files | F163 |
| ping (gate) | no answer from the own address, only in the sandbox | D178 |

What this cannot do: images that need a real Linux kernel (modules, eBPF, KVM, real mounts) will not run, however good the tools are. Passing all tests of `sweep.sh`
also says little about images that are not in it: one command each was tried.
