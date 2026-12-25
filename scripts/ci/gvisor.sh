#!/bin/bash
# gVisor's syscall tests (/t/*_test of tests/conformance/gvisor.Dockerfile), one result per test case.
#   scripts/ci/gvisor.sh run OUT IMAGE [REF]   writes OUT/results.tsv: binary:Suite.Case STATE COMPLAINT
#       REF: results.tsv of real Linux; only the cases that pass there are run.
#       RUNNER=docker | path of winlinux.exe   J=containers at once   SHARD=I/N   DEADLINE=seconds
#       EXPECT=list: a listed case that does not pass is run once more, alone.
#   scripts/ci/gvisor.sh report OUT [LIST]     GitHub annotations; fails if a case of LIST did not pass
#   scripts/ci/gvisor.sh unpack DIR            results.tsv from the files of scripts/dev/ci-results.sh
#   scripts/ci/gvisor.sh selftest
export MSYS_NO_PATHCONV=1 PYTHONUTF8=1
py=python3; $py -c '' 2>/dev/null || py=python
exec "$py" - "$@" <<'EOF_PY'
import base64, glob, gzip, itertools, os, queue, re, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

RUNNER = os.environ.get('RUNNER', 'target/release/winlinux.exe')
DEADLINE = time.time() + float(os.environ.get('DEADLINE', 5400))
IDLE, CASE, BINARY, HANGS = 60, 120, 900, 10  # seconds without output, per case, per binary; hangs per binary
# the shell stays pid 1: a test that is pid 1 gets no signals it does not handle
SHELL = ('cd /tmp; export TEST_TMPDIR=/tmp; [ -d "$1.runfiles" ] && export RUNFILES_DIR="$1.runfiles" '
         'TEST_SRCDIR="$1.runfiles"; "$@" --gtest_color=no 2>&1; echo "GV-EXIT $?"')
counter = itertools.count()

def start(image, *args):
    name = 'gv%d-%d' % (os.getpid(), next(counter))
    cmd = (['docker', 'run', '--rm', '--name', name, '--security-opt', 'seccomp=unconfined']
           if RUNNER == 'docker' else [RUNNER, 'run', '--security-opt', 'seccomp=unconfined'])
    p = subprocess.Popen(cmd + [image, 'sh', '-c', SHELL, '_', *args], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    def kill():
        if RUNNER == 'docker':
            subprocess.run(['docker', 'kill', name], capture_output=True)
        p.kill()  # winlinux: its job takes the container with it
    q = queue.Queue()
    def pump():
        for line in p.stdout:
            q.put(line[:600].decode('utf-8', 'replace').rstrip('\r\n'))
        q.put(None)
    threading.Thread(target=pump, daemon=True).start()
    return q, kill

def tidy(s):
    s = re.sub(r'\x1b\[[0-9;]*m', '', s)
    s = re.sub(r'^[IWEF]\d{4} [\d:.]+ +\d+ ', '', s)
    s = re.sub(r'0x[0-9a-f]+', '0x?', s)
    s = re.sub(r'/tmp/[^\s"\',:)]+', '/tmp/?', s)
    return ' '.join(s.split())

def complaint(out):
    """The first thing the case said that explains its state."""
    out = [l for l in out if l.strip()]
    for i, l in enumerate(out):
        m = re.search(r'([^/\s]+):(\d+): (?:Failure|Skipped)$', l)
        if m:
            return (m[1] + ':' + m[2] + ' ' + ' '.join(tidy(x)[:110] for x in out[i + 1:i + 6]))[:260]
    for l in out:
        if re.search(r'winlinux|panick|Check failed|CHECK|not implemented|Sanitizer', l):
            return tidy(l)[:260]
    return ' / '.join(tidy(x)[:100] for x in out[-3:])[:260]

def pattern(todo, cases):
    """--gtest_filter arguments for (the first of) todo; none if that is the whole binary."""
    if len(todo) == len(cases):
        return []
    want, suites, pats = set(todo), {}, []
    for c in cases:
        suites.setdefault(c.split('.')[0], []).append(c)
    for s, cs in suites.items():
        sel = [c for c in cs if c in want]
        pats += [s + '.*'] if sel and len(sel) == len(cs) else sel
    take, size = [], 0
    for p in pats:
        size += len(p) + 1
        if size > 8000:  # Windows command lines end at 32k
            break
        take.append(p)
    return ['--gtest_filter=' + ':'.join(take)]

def run_binary(image, binary, cases, selected):
    res, todo, hangs = {}, list(selected), 0
    end = min(time.time() + BINARY, DEADLINE)
    while todo:
        if time.time() >= end or hangs >= HANGS:
            res.update((c, ('NOTRUN', 'time or hang limit of the binary')) for c in todo)
            break
        q, kill = start(image, '/t/' + binary, *pattern(todo, cases))
        cur, out, code, hung, done, until = None, [], None, False, 0, end
        while True:
            try:
                line = q.get(timeout=max(0.1, min(IDLE, until - time.time(), end - time.time())))
            except queue.Empty:
                hung = True
                kill()
                break
            if line is None:
                break
            m = re.search(r'\[ RUN      \] (\S+)', line)
            if m:
                cur, out, until = m[1], [], time.time() + CASE
                continue
            m = re.search(r'\[ +(OK|FAILED|SKIPPED) +\] (\S+?)(?:,| \(|$)', line)
            if m and m[2] == cur:
                state = {'OK': 'PASS', 'FAILED': 'FAIL', 'SKIPPED': 'SKIP'}[m[1]]
                res[cur] = (state, '' if state == 'PASS' else complaint(out))
                cur, out, until, done = None, [], end, done + 1
            elif line.startswith('GV-EXIT '):
                code = line.split()[1]
                kill()  # something the test left behind may keep the pipe open
                break
            elif len(out) < 200:
                out.append(line)
            else:
                out = out[:100] + out[150:] + [line]
            if time.time() >= until:
                hung = True
                kill()
                break
        if hung:
            hangs += 1
            state = 'NOTRUN' if time.time() >= end else 'HANG'
            res[cur if cur else todo[0]] = (state, complaint(out))
        elif cur:
            res[cur] = ('CRASH', 'exit %s: %s' % (code, complaint(out)))
        elif not done:
            # nothing ran: the binary does not start, or its setup dies
            why = ('NOTRUN', 'not run by gtest') if code == '0' else ('CRASH', 'before any case, exit %s: %s' % (code, complaint(out)))
            res.update((c, why) for c in todo)
        todo = [c for c in todo if c not in res]
    return {binary + ':' + c: res[c] for c in selected if c in res}

def output(image, *args):
    q, kill = start(image, *args)
    lines = []
    while True:
        try:
            line = q.get(timeout=IDLE)
        except queue.Empty:
            line = None
        if line is None or line.startswith('GV-EXIT '):
            kill()
            return lines
        lines.append(line)

def listing(image, binary):
    cases, suite = [], None
    for line in output(image, '/t/' + binary, '--gtest_list_tests'):
        s = re.match(r'([\w/]+)\.(\s+#.*)?$', line)
        c = re.match(r'  ([\w/]+)(\s+#.*)?$', line)
        if s:
            suite = s[1]
        elif c and suite and 'DISABLED_' not in suite + c[1]:
            cases.append(suite + '.' + c[1])
    return cases

def load(path):
    rows = {}
    for line in open(path, encoding='utf-8'):
        f = line.rstrip('\n').split('\t')
        rows[f[0]] = (f[1], f[2] if len(f) > 2 else '')
    return rows

def names(path):
    return {l.strip() for l in open(path, encoding='utf-8') if l.strip() and not l.startswith('#')}

def run(out, image, ref=None):
    jobs = int(os.environ.get('J', 3))
    work = {}  # binary -> (all cases, cases to run)
    if ref:
        for name, (state, _) in load(ref).items():
            b, c = name.split(':', 1)
            cases, sel = work.setdefault(b, ([], []))
            cases.append(c)
            if state == 'PASS':
                sel.append(c)
    else:
        ls = start_ls(image)
        with ThreadPoolExecutor(jobs) as ex:
            for b, cases in zip(ls, ex.map(lambda b: listing(image, b), ls)):
                work[b] = (cases or ['*'], cases or ['*'])
    order = sorted((b for b in work if work[b][1]), key=lambda b: (-len(work[b][1]), b))
    i, n = map(int, os.environ.get('SHARD', '0/1').split('/'))
    bins, load_ = [[] for _ in range(n)], [0] * n
    for b in order:  # the biggest first, each to the emptiest shard
        k = load_.index(min(load_))
        bins[k].append(b)
        load_[k] += len(work[b][1]) + 20
    def one(b):
        t = time.time()
        r = run_binary(image, b, *work[b])
        print(b, '%d/%d pass, %ds' % (sum(s == 'PASS' for s, _ in r.values()), len(r), time.time() - t), flush=True)
        return r
    res = {}
    with ThreadPoolExecutor(jobs) as ex:
        for r in ex.map(one, bins[i]):
            res.update(r)
    expect = os.environ.get('EXPECT')
    if expect:
        again = sorted(k for k in names(expect) if k in res and res[k][0] != 'PASS')
        for k in again[:30]:
            b, c = k.split(':', 1)
            new = run_binary(image, b, work[b][0], [c])[k]
            print('again', k, new[0])
            if new[0] == 'PASS':
                res[k] = new
    os.makedirs(out, exist_ok=True)
    with open(out + '/results.tsv', 'w', encoding='utf-8', newline='\n') as f:
        for k in sorted(res):
            f.write('%s\t%s\t%s\n' % (k, *res[k]))

def start_ls(image):
    cmd = ['docker', 'run', '--rm'] if RUNNER == 'docker' else [RUNNER, 'run']
    out = subprocess.run(cmd + [image, 'ls', '/t'], capture_output=True, check=True).stdout.decode()
    return [b for b in out.split() if b.endswith('_test')]

def say(level, title, text):
    text = text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print('::%s title=%s::%s' % (level, title, text))

def chunks(lines, size=3600):
    piece = ''
    for l in lines:
        if piece and len(piece) + len(l) > size:
            yield piece
            piece = ''
        piece += l + '\n'
    if piece:
        yield piece

def pack(rows, keep_text):
    text = ''.join('%s\t%s\t%s\n' % (k, s, c if keep_text else '') for k, (s, c) in sorted(rows.items()))
    return base64.b64encode(gzip.compress(text.encode(), 9)).decode()

def report(out, expect=None):
    rows = load(out + '/results.tsv')
    label = os.environ.get('LABEL', '')
    count = {}
    for s, _ in rows.values():
        count[s] = count.get(s, 0) + 1
    expected = names(expect) if expect else set()
    summary = ' '.join('%s %d' % x for x in sorted(count.items()))
    say('notice', 'count ' + label, '%d cases: %s; %d of them listed' % (len(rows), summary, len(expected & set(rows))))
    groups = {}
    for k, (s, c) in rows.items():
        if s != 'PASS':
            b, case = k.split(':', 1)
            groups.setdefault((b, s, c), []).append(case)
    lines = []
    for (b, s, c), cs in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        cs.sort()
        shown = ' '.join(cs[:4]) + (' +%d' % (len(cs) - 4) if len(cs) > 4 else '')
        lines.append('%s %s %s | %s' % (b, s, shown, c))
    for i, piece in zip(range(9), chunks(lines)):
        say('warning', 'why %s-%d' % (label, i), piece)
    if os.environ.get('PACK'):  # every result, for unpack: annotations are all we can read
        data = pack(rows, True)
        if len(data) > 9 * 4000:
            data = pack(rows, False)
        for i in range(0, min(len(data), 9 * 4000), 4000):
            say('notice', 'data %s-%d' % (label, i // 4000), data[i:i + 4000])
        if len(data) > 9 * 4000:
            say('error', 'data ' + label, 'results do not fit into the annotations')
    bad = sorted(k for k in expected if k in rows and rows[k][0] != 'PASS')
    for i, piece in zip(range(8), chunks(['%s %s | %s' % (k, *rows[k]) for k in bad])):
        say('error', 'these used to pass %s-%d' % (label, i), piece)
    if bad:
        sys.exit(1)

def unpack(directory):
    sys.stdout.reconfigure(newline='\n')
    for path in sorted(glob.glob(directory + '/*.txt')):
        parts = re.findall(r'^===== notice data \S*-(\d+)\n(\S+)$', open(path, encoding='utf-8').read(), re.M)
        if parts:
            data = ''.join(p for _, p in sorted(parts, key=lambda x: int(x[0])))
            sys.stdout.write(gzip.decompress(base64.b64decode(data)).decode())

def selftest():
    """run_binary against a fake binary whose case b crashes and whose case d hangs."""
    global start, IDLE
    IDLE = 3
    fake = r'''
import sys, time, os
want = sys.argv[1].split('=')[1].split(':') if len(sys.argv) > 1 else ['S.*']
for c in 'abcde':
    if 'S.*' not in want and 'S.' + c not in want: continue
    print('[ RUN      ] S.' + c, flush=True)
    if c == 'b': print('boom', flush=True); print('GV-EXIT 139', flush=True); sys.exit()
    if c == 'c': print('x/y.cc:7: Failure\nValue of: 0x12 /tmp/q1', flush=True); print('[  FAILED  ] S.c, where GetParam() = 1 (0 ms)', flush=True); continue
    if c == 'd': time.sleep(30)
    print('[       OK ] S.%s (0 ms)' % c, flush=True)
print('GV-EXIT 0', flush=True)
'''
    def start(image, binary, *args):
        p = subprocess.Popen([sys.executable, '-c', fake, *args], stdout=subprocess.PIPE)
        q = queue.Queue()
        def pump():
            for line in p.stdout:
                q.put(line.decode().rstrip())
            q.put(None)
        threading.Thread(target=pump, daemon=True).start()
        return q, p.kill
    cases = ['S.' + c for c in 'abcde']
    r = run_binary('img', 'x_test', cases, cases)
    got = [r['x_test:' + c][0] for c in cases]
    assert got == ['PASS', 'CRASH', 'FAIL', 'HANG', 'PASS'], got
    assert r['x_test:S.c'][1] == 'y.cc:7 Value of: 0x? /tmp/?', r
    assert pattern(['S.a'], cases) == ['--gtest_filter=S.a'] and pattern(cases, cases) == []
    assert pattern(['S.a', 'T.a'], ['S.a', 'T.a', 'T.b']) == ['--gtest_filter=S.*:T.a']
    print('selftest OK')

cmd, args = sys.argv[1], sys.argv[2:]
{'run': run, 'report': report, 'unpack': unpack, 'selftest': selftest}[cmd](*args)
EOF_PY
