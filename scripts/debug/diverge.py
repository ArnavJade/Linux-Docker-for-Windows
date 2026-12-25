#!/usr/bin/env python3
"""Where did a program first go another way than on Linux? (E3 in docs/archive/FASTER.md)

    scripts/debug/diverge.py LINUX OURS [-n N] [-v]
    scripts/debug/diverge.py --condense LINUX > FILE      what a comparison needs of it, some KB
    scripts/debug/diverge.py --files tests/truth/images/*.gz    the files of /proc and /sys that they found

LINUX: tests/truth/images/NAME.gz of scripts/dev/record.sh, or a trace (strace -f -X raw -y); OURS: another one, or the output of
`winlinux run --strace` (it may hold the program's own output, too). In the order of our run:
1. calls with an outcome (success, or which error) that the same call never had on Linux. "The same" is
   its name, the paths in it, what kind of file it is about, and the option it asks for; not the thread,
   as the work of Go or Java programs moves between threads.
2. programs that end in another way or never do: for one that should not have ended, what it did last and what it said;
   for one that should have, what each of its threads is in and did before.
3. programs that ran on one side only.
Not shown: calls that only one side made, unless they fail (-v); those that differ by nature (NOISE).
Ends with 1 if anything was found."""
import argparse, collections, gzip, json, re, sys

# (call, reason): their results depend on time or on the machine, not on how well we do
NOISE = {
    "futex": "who comes first", "sched_yield": "", "getpid": "", "gettid": "", "brk": "addresses", "clock_nanosleep": "",
    "nanosleep": "", "restart_syscall": "", "rt_sigreturn": "", "set_robust_list": "", "rseq": "we have none", "madvise": "",
    "getrandom": "", "clock_gettime": "no vDSO", "gettimeofday": "no vDSO", "time": "no vDSO",
}
# after these errors a program just tries again
AGAIN = {"EAGAIN", "EINTR", "EINPROGRESS", "ERESTARTSYS", "ERESTARTNOINTR", "ERESTARTNOHAND", "ERESTART_RESTARTBLOCK", "ETIMEDOUT"}
MAKES = {"clone", "clone3", "fork", "vfork"}

Call = collections.namedtuple("Call", "name args res line th at")
# where the option is that says what the call does
OPTION = {"ioctl": [1], "fcntl": [1], "prctl": [0], "arch_prctl": [0], "setsockopt": [1, 2], "getsockopt": [1, 2],
          "epoll_ctl": [1], "socket": [0, 1, 2], "mmap": [2, 3], "shmctl": [1], "semctl": [2], "msgctl": [1]}


class Thread:
    def __init__(self, tid):
        self.tid, self.calls, self.kids, self.prog, self.end, self.open, self.execs, self.fault = tid, [], [], "", "", None, 0, None


# Linux' numbers from 1 on: this also runs on Windows, whose Python has others
ERRNO = """EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD EAGAIN ENOMEM EACCES EFAULT ENOTBLK EBUSY EEXIST EXDEV
ENODEV ENOTDIR EISDIR EINVAL ENFILE EMFILE ENOTTY ETXTBSY EFBIG ENOSPC ESPIPE EROFS EMLINK EPIPE EDOM ERANGE EDEADLK
ENAMETOOLONG ENOLCK ENOSYS ENOTEMPTY ELOOP - ENOMSG EIDRM ECHRNG EL2NSYNC EL3HLT EL3RST ELNRNG EUNATCH ENOCSI EL2HLT
EBADE EBADR EXFULL ENOANO EBADRQC EBADSLT - EBFONT ENOSTR ENODATA ETIME ENOSR ENONET ENOPKG EREMOTE ENOLINK EADV
ESRMNT ECOMM EPROTO EMULTIHOP EDOTDOT EBADMSG EOVERFLOW ENOTUNIQ EBADFD EREMCHG ELIBACC ELIBBAD ELIBSCN ELIBMAX
ELIBEXEC EILSEQ ERESTART ESTRPIPE EUSERS ENOTSOCK EDESTADDRREQ EMSGSIZE EPROTOTYPE ENOPROTOOPT EPROTONOSUPPORT
ESOCKTNOSUPPORT EOPNOTSUPP EPFNOSUPPORT EAFNOSUPPORT EADDRINUSE EADDRNOTAVAIL ENETDOWN ENETUNREACH ENETRESET
ECONNABORTED ECONNRESET ENOBUFS EISCONN ENOTCONN ESHUTDOWN ETOOMANYREFS ETIMEDOUT ECONNREFUSED EHOSTDOWN
EHOSTUNREACH EALREADY EINPROGRESS ESTALE EUCLEAN ENOTNAM ENAVAIL EISNAM EREMOTEIO EDQUOT ENOMEDIUM EMEDIUMTYPE
ECANCELED ENOKEY EKEYEXPIRED EKEYREVOKED EKEYREJECTED EOWNERDEAD ENOTRECOVERABLE ERFKILL -""".split()


def errname(n):
    return ERRNO[n - 1] if 0 < n <= len(ERRNO) and ERRNO[n - 1] != "-" else f"E{n}"


def outcome(res):
    """'ok', the name of an error, or '?' for none."""
    m = re.match(r"-1 (E[A-Z0-9_]+)", res)
    if m:
        return m[1]
    m = re.match(r"-(\d+)\b", res)
    if m and int(m[1]) < 4096:
        return errname(int(m[1]))
    return "?" if res.startswith("?") else "ok"


def lines_linux(f):
    """(tid, 'call(args) = res' or an end) with calls that were interrupted put together"""
    half = {}
    for line in f:
        m = re.match(r"(\d+) +(?:[\d:.]+ )?(.*)", line.rstrip("\n"))
        if not m:
            continue
        tid, t = int(m[1]), m[2]
        if t.endswith("<unfinished ...>"):
            half[tid] = t[: -len("<unfinished ...>")].rstrip()
            yield tid, half[tid] + " ..."
            continue
        r = re.match(r"<\.\.\. \w+ resumed>(.*)", t)
        if r:
            t = half.pop(tid, "") + r[1]
        yield tid, t


def lines_ours(f):
    for line in f:
        for m in re.finditer(r"\[strace (\d+) (\d+)\] (.*?)(?=\[strace \d+ \d+\] |$)", line.rstrip("\r\n")):
            yield int(m[2]), m[3]


def load(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", errors="replace") as f:
        ours = any("[strace " in l for l in (f.readline() for _ in range(2000)))
    threads, order, kid_of, at = {}, [], {}, 0
    with op(path, "rt", errors="replace") as f:
        for tid, t in (lines_ours if ours else lines_linux)(f):
            th = threads.get(tid)
            if th is None or th.end:  # a number may be used again
                th = threads[tid] = Thread(tid)
                order.append(th)
            if t.startswith("+++ "):
                th.end = t.strip("+ ").replace("exited with ", "exit ").replace("killed by SIG", "killed by ")
                continue
            if t.startswith("---"):
                if th.fault is None and re.match("--- signal (4|7|8|11) ", t):
                    th.fault = len(th.calls), t
                continue
            if t.endswith(" ..."):
                th.open = t[:-4]
                continue
            m = re.match(r"(\w+)\((.*)\) += (.*)", t)
            if not m:
                continue
            th.open = None
            c = Call(m[1], m[2], m[3], t, th, at)
            at += 1
            th.calls.append(c)
            if ours and re.match(r"(thread )?exit |killed by ", c.res):
                th.end = c.res.replace("thread ", "")
            if c.name in MAKES and re.match(r"\d+", c.res):
                th.kids.append(int(re.match(r"\d+", c.res)[0]))
                kid_of.setdefault(th.kids[-1], th)
            if c.name.startswith("execve") and outcome(c.res) == "ok":
                p = re.search(r'"([^"]*)"', c.args)
                # the first: the last tells already whether all went well
                th.prog = th.prog or (p[1] if p else "?")
                th.execs += 1
    # a child may speak before its parent's call returns, so parents are looked up only now
    for th in order:
        par = kid_of.get(th.tid)
        th.parent = par if par is not th else None
        if not th.prog and th.parent:
            th.prog = th.parent.prog
    return order


def chain(th):
    c, n = [], 0
    while th and n < 40:
        c.append(th.prog.rsplit("/", 1)[-1])
        th, n = th.parent, n + 1
    return tuple(c)


def tidy(path):
    """Without what is made up anew in each run."""
    path = re.sub(r"\d{3,}", "#", path)
    return re.sub(r"(?<=[/.])[A-Za-z0-9]*(?:[a-z][A-Z0-9]|[A-Z0-9][a-z])[A-Za-z0-9]{4,}$", "#", path) if path.startswith("/tmp") else path


def number(x):
    try:
        return int(x.strip(), 0)
    except ValueError:
        return x.strip()


def key(c):
    """What a call is about."""
    data = c.name in ("write", "read", "writev", "readv", "pwrite64", "pread64", "sendto", "recvfrom", "sendmsg", "recvmsg")
    names = [] if data else re.findall(r'"((?:[^"\\]|\\.)*)"', c.args)
    if c.name.startswith("execve"):
        names = names[:1]
    fd = re.match(r"-?\d+<([^>]*)>", c.args)
    file = re.sub(r":\[?\d+\]?$", "", fd[1]) if fd else ""
    opt = ()
    if c.name in OPTION:
        names, a = [], re.sub(r"<[^>]*>", "", c.args).split(",")
        opt = tuple(number(a[i]) for i in OPTION[c.name] if i < len(a))
    if names and names[0].startswith("/"):
        file = ""  # the directory does not count
    return c.name, tuple(map(tidy, names)), tidy(file), opt


def of_machine(c):
    """The recordings were made with cgroup v1 and without IPv6."""
    return "/sys/fs/cgroup" in c.args or c.name == "socket" and number(c.args.split(",")[0]) == 10


def useful(threads):
    all = [c for th in threads for c in th.calls if c.name not in NOISE and not of_machine(c) and outcome(c.res) not in AGAIN and outcome(c.res) != "?"]
    return sorted(all, key=lambda c: c.at)


def cut(s, n=190):
    return s if len(s) <= n else s[: n - 3] + "..."


def outcomes(threads):
    """{key: {outcome: a line with it}}"""
    known = collections.defaultdict(dict)
    for c in useful(threads):
        known[key(c)].setdefault(outcome(c.res), c.line)
    return known


def condense(path):
    A = load(path)
    out = {
        "calls": [[k, {o: cut(l) for o, l in v.items()}] for k, v in outcomes(A).items()],
        "threads": [[chain(a), a.execs, a.end] for a in A],
    }
    sys.stdout.buffer.write(gzip.compress(json.dumps(out, separators=(",", ":")).encode(), 9, mtime=0))


def tuples(x):
    return tuple(map(tuples, x)) if isinstance(x, list) else x


def reference(path):
    """(outcomes, [(chain, how many programs it ran, end)]) of a recording in either form"""
    with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
        whole = f.read(9) == b'{"calls":' and json.loads(b'{"calls":' + f.read())
    if whole:
        known = collections.defaultdict(dict, {tuples(k): v for k, v in whole["calls"]})
        return known, [(tuple(c), n, e) for c, n, e in whole["threads"]]
    A = load(path)
    return outcomes(A), [(chain(a), a.execs, a.end) for a in A]


def before_end(threads, th, n=14):
    """What the process of `th` said, and what it did just before it ended."""
    root = {th.tid}
    for t in threads:  # in the order in which they came
        if t.parent and t.parent.tid in root and not t.execs:
            root.add(t.tid)
    stop = th.calls[-1].at if th.calls else 0
    mine = sorted((c for t in threads if t.tid in root for c in t.calls if c.at <= stop), key=lambda c: c.at)
    said = [c for c in mine if c.name in ("write", "writev") and re.match(r'[12](<[^>]*>)?, "', c.args)]
    last = [c for c in mine if c.name not in NOISE][-n:]
    text = "".join(f"\n    said: {cut(c.line, 280)}" for c in said[-6:] if c not in last)
    return text + "".join(f"\n    last: {c.th.tid} {cut(c.line)}" for c in last)


def still(threads, th, n=5):
    """What each thread of the process of `th` waits for, and what it did before."""
    root = {th.tid}
    for t in threads:
        if t.parent and t.parent.tid in root and not t.execs:
            root.add(t.tid)
    alive = [t for t in threads if t.tid in root and not t.end]
    text = ""
    for t in alive[:8]:
        text += "".join(f"\n    {t.tid} did: {cut(c.line)}" for c in t.calls[-n:])
        text += f"\n    {t.tid} is in: {cut(t.open) if t.open else 'its own code'}"
    return text + (f"\n    and {len(alive) - 8} more threads" if len(alive) > 8 else "")


def first_fault(threads, n=30):
    """What the thread that first had a fault did before it."""
    for t in threads:
        if t.fault:
            at, what = t.fault
            print(f"first fault: {' < '.join(chain(t))}")
            print("\n".join(f"    {t.tid} did: {cut(c.line)}" for c in t.calls[max(0, at - n):at]) + f"\n    {t.tid} {what}")
            return


def files(paths):
    seen = set()
    for path in paths:
        for (name, names, *_), known in reference(path)[0].items():
            if "ok" in known and re.match("open|new|stat|access|faccess|readlink", name):
                seen |= {n.rstrip("/") for n in names[:1] if re.match("/(proc|sys)/", n)}
    print("\n".join(sorted(seen)))


def main():
    if sys.argv[1:2] == ["--files"]:
        return files(sys.argv[2:])
    if sys.argv[1:2] == ["--condense"]:
        return condense(sys.argv[2])
    ap = argparse.ArgumentParser()
    ap.add_argument("linux"), ap.add_argument("ours")
    ap.add_argument("-n", type=int, default=12, help="how many differences to show")
    ap.add_argument("-v", action="store_true", help="also failed calls that Linux never made")
    o = ap.parse_args()
    (known, A), B = reference(o.linux), load(o.ours)
    if not A or not B:
        sys.exit(f"no calls in {o.linux if not A else o.ours}")
    calls, ends, alone, seen = [], [], [], {}
    for d in useful(B):
        k, r = key(d), outcome(d.res)
        if r in known[k] or not known[k] and (r == "ok" or not o.v):
            continue
        if (k, r) in seen:
            seen[k, r][1] += 1
            continue
        i = d.th.calls.index(d)
        was = next(iter(known[k].values())) if known[k] else "(no such call)"
        text = f"{' < '.join(chain(d.th))}\n    before: {cut(d.th.calls[i-1].line) if i else '(first call)'}\n    linux:  {cut(was)}\n    ours:   {cut(d.line)}"
        seen[k, r] = [text, 1]
    calls = [t + (f"\n    {n} times" if n > 1 else "") for t, n in seen.values()]
    # threads come and go; what counts are the programs
    pool = collections.defaultdict(list)
    for th in B:
        pool[chain(th)].append(th)
    for c, execs, end in A:
        if not pool[c]:
            if execs:
                alone.append(f"{' < '.join(c)}\n    ran only on linux")
            continue
        b = pool[c].pop(0)
        # "none" on linux: it was stopped when the test had its answer
        if execs and end != b.end and end:
            last = before_end(B, b) if b.end else still(B, b)
            ends.append(f"{' < '.join(c)}\n    end on linux: {end}; ours: {b.end or 'none'}{last}")
        elif execs and not end and b.end:
            ends.append(f"{' < '.join(c)}\n    goes on on linux; ours: {b.end}{before_end(B, b)}")
    for c, l in pool.items():
        alone += [f"{' < '.join(c)}\n    ran only here"] * any(t.execs for t in l)
    found = calls + ends + alone
    print(f"{len(A)} threads on linux, {len(B)} here; {len(calls)} calls, {len(ends)} ends, {len(alone)} programs differ")
    for i, f in enumerate(found[: o.n]):
        print(f"{i + 1}. {f}")
    if found:
        first_fault(B)
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
