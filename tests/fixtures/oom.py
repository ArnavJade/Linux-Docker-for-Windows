# Memory limit of 128 MB (init.ps1, s4-mem-limit): what fits, what mmap refuses, and what
# is only refused when it is touched, by the program or by a system call: SIGKILL, as Linux.
import os, sys
b = bytearray(50 << 20)
out = ['50ok']
try:
    bytearray(100 << 20)
    out.append('touched')
except MemoryError:
    out.append('MemoryError')
del b  # fork copies memory here, which counts
def child(f):
    pid = os.fork()
    if pid == 0:
        os.close(2)
        f()
        os._exit(0)
    return str(os.waitpid(pid, 0)[1])
out.append(child(lambda: bytearray(300 << 20).__setitem__(slice(None), b'x' * (300 << 20))))
def call():
    import mmap
    m = mmap.mmap(-1, 1 << 30, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    f = open('/dev/zero', 'rb', 0)
    f.readinto(memoryview(m))
out.append(child(call))
print(*out)
