# LTP: what passes on Linux but not in winlinux (first run, 2026-12-22)

Workflow `conformance`, run 51021627542, commit `4dc8b88`, LTP 20260529 `runtest/syscalls`. Reference: Docker on
the Ubuntu runner. **967 tests pass there, 550 of them pass in winlinux, 417 do not.**

- **This list is not complete:** it names 265 of the 417. The annotation was cut at 4 KB, in the
  middle of `ptrace01`; about 152 names that sort after it (`ptrace*` to `write*`) are missing.
  The workflow is changed to publish all names with the first two complaints of each test, but **that version
  has not run on GitHub yet** (only its script was tried here with invented logs).
- **No reason is known for any line.** Nobody has read a log of a failing test. The areas below are sorted by name
  only; one missing thing in LTP's common setup may explain many failures at once. Look for that first.
- The run is older than the SysV IPC and AF_UNIX changes: some `msg*` may pass now.
- SKIP = the test found a feature missing (TCONF). HANG = killed after 60 s.
- `tests/conformance/ltp.txt` (tests that must keep passing) is still empty, so CI cannot report a regression yet.

## A. Files, directories, permissions (54)

- **HANG** (2): creat05 link05
- **FAIL** (42): chdir04 chmod05 dirtyc0w fallocate02 fchmod01 fchmod02 fchmod03 fchmod04 fchmod05 fchown05 fdatasync02 fstat02 fstat02_64 fstatat01 fsync03 ftruncate03 ftruncate03_64 linkat01 lstat02 lstat02_64 mknod01 name_to_handle_at03 nftw01 nftw6401 open02 open04 open08 open11 open13 posix_fadvise02 posix_fadvise02_64 posix_fadvise03 posix_fadvise03_64 posix_fadvise04 posix_fadvise04_64 pread02 pread02_64 preadv02 preadv02_64 preadv202 preadv202_64 prot_hsymlinks
- **SKIP** (10): cachestat02 fgetxattr03 file_attr04 getxattr01 listmount03 listmount04 lseek11 openat03 openat201 openat203

## B. fcntl, dup, locks, close_range (32)

- **FAIL** (30): close_range02 dup03 dup06 dup3_02 fcntl11 fcntl11_64 fcntl12 fcntl12_64 fcntl14 fcntl14_64 fcntl21 fcntl21_64 fcntl23 fcntl23_64 fcntl24 fcntl24_64 fcntl25 fcntl25_64 fcntl26 fcntl26_64 fcntl27 fcntl27_64 fcntl30 fcntl30_64 fcntl31 fcntl31_64 fcntl32 fcntl32_64 fcntl37 fcntl37_64
- **SKIP** (2): fcntl40 fcntl40_64

## C. Pipes, poll, epoll, eventfd, inotify (38)

- **HANG** (2): epoll01 inotify09
- **FAIL** (36): epoll_create02 epoll_ctl04 epoll_ctl05 epoll_pwait01 epoll_pwait03 epoll_wait01 epoll_wait02 epoll_wait05 epoll_wait06 eventfd2_03 inotify01 inotify02 inotify04 inotify05 inotify11 inotify12 pipe06 pipe07 pipe12 pipe13 pipe15 pipe2_04 pipeio_1 pipeio_2 pipeio_3 pipeio_4 pipeio_5 pipeio_6 pipeio_7 pipeio_8 poll02 poll03 pselect01 pselect01_64 pselect02 pselect02_64

## D. Memory (30)

- **FAIL** (26): madvise02 madvise10 membarrier01 memfd_create01 memfd_create02 mincore02 mincore03 mlock05 mlock201 mlock203 mmap03 mmap04 mmap06 mmap08 mmap09 mmap12 mmap14 mmap18 mmap20 mprotect01 mremap01 mremap03 mremap05 mremap06 msync03 munlockall01
- **SKIP** (4): madvise12 memfd_create04 mseal01 mseal02

## E. Processes, signals, credentials, namespaces (58)

- **FAIL** (37): abort01 arch_prctl01 clone05 clone08 clone302 execve03 execve06 execveat01 execveat02 fork06 fork14 getcpu01 getpriority02 getrandom05 getrusage04 ioctl_ns02 ioctl_ns03 ioctl_ns04 ioctl_ns06 kill05 kill11 nice02 nice03 nice04 pause01 personality01 pidfd_getfd01 pidfd_getfd02 pidfd_send_signal01 pidfd_send_signal02 prctl02 prctl03 prctl05 prctl08 prctl09 prctl10 ptrace01
- **SKIP** (21): add_key01 add_key02 add_key03 add_key04 ioctl_pidfd01 ioprio_get01 ioprio_set01 ioprio_set02 ioprio_set03 kcmp01 kcmp02 kcmp03 keyctl01 keyctl03 keyctl04 keyctl05 keyctl06 keyctl08 lsm_list_modules01 process_vm_readv01 process_vm_writev01

## F. Time and futex (16)

- **FAIL** (12): adjtimex03 clock_getres01 clock_nanosleep01 clock_nanosleep02 futex_cmp_requeue01 futex_cmp_requeue02 futex_wait03 futex_wait05 futex_wake02 futex_wake03 gettimeofday01 nanosleep01
- **SKIP** (4): futex_waitv01 futex_waitv02 futex_waitv03 get_robust_list01

## G. Sockets (9)

- **FAIL** (9): accept01 accept02 accept03 bind01 connect01 connect02 getpeername01 getsockname01 getsockopt01

## H. SysV IPC and POSIX queues (25)

- **FAIL** (25): mq_notify01 mq_notify02 mq_notify03 mq_timedreceive01 mq_timedsend01 mq_unlink01 msgctl01 msgctl02 msgctl03 msgctl04 msgctl06 msgctl12 msgget01 msgget02 msgrcv01 msgrcv02 msgrcv05 msgrcv06 msgrcv07 msgrcv08 msgsnd01 msgsnd02 msgsnd05 msgsnd06 msgstress01

## I. ioctl (3)

- **FAIL** (2): ioctl01 ioctl07
- **SKIP** (1): ioctl10

