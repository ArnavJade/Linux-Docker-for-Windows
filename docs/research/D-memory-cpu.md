# D — Memory and CPU translation: audit + research

Scope: ISSUES.md D1–D7 (+B4, B14). Code read: `engine-cpu/src/{mem,elf,rewrite,cpu,backend}.rs`,
`engine-syscalls/src/{shm,sysvshm}.rs`, `sys.rs` (mmap/mprotect/mremap/madvise/msync/brk), `lib.rs`
(exec, `/proc/self/maps`), `fork.rs` (snapshot of VMAs/views), `signal.rs` (frame size).
Nothing was built or run: every "verified" below means *read in code or docs*; every item marked
**[spike]** is a claim that needs a 20-line experiment before design work depends on it.
Date of audit: 2026-12-19. IDs: audit findings `D-G<n>`, designs `§2.x`.

---------------------------------------------------------------------------------------------------
## 1. Audit findings

Severity: P0 corrupts data/breaks most images · P1 breaks a known class of images · P2 rare semantic
difference · P3 cosmetic/perf. "Fix" points to the design in §2.

### 1.1 Memory (mem.rs, sys.rs)

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| D-G1 | **P1** | **MAP_SHARED of a file shorter than the mapping is silently truncated or turned into a private copy.** `n = len.min(size-off)` maps only up to EOF and the VMA is only `page_up(n)` long, so the rest of the requested range is *unmapped* (a later mmap can land there; touching it is SIGSEGV, Linux gives SIGBUS only past EOF-page and the VMA stays). `off >= size` (new/empty file, `mmap` then `ftruncate`, LMDB-style "map 1 GiB of an 8 KiB file") falls through to the *private copy* path: **writes never reach the file** (silent data loss). Same for `/proc`, `/dev` virtual files and `MAP_SHARED_VALIDATE` (`flags & 3 == MAP_SHARED` is false for value 3, and flags&3==0 is not EINVAL). | sys.rs:423, 439-455, 474-480; mem.rs:301-351 | §2.1 (placeholder tail + grow-on-fault), §2.9 |
| D-G2 | **P1** | **`MAP_SHARED|MAP_FIXED` falls back to private anonymous/file copy** (`shared = … && !fixed && !noreplace`). Not shared with fork children, not written back. Real users: **.NET 7+ W^X double mapping** (memfd mapped twice, second view `MAP_FIXED` over a PROT_NONE reservation), Mono, Firefox/V8 JIT double maps, Chromium IPC. The QEMU-user bug tracker documents .NET crashing whenever MAP_SHARED emulation is wrong; `DOTNET_EnableWriteXorExecute=0` is the documented workaround. | sys.rs:423; mem.rs:11 | §2.1 (needs placeholders). Interim: set `DOTNET_EnableWriteXorExecute=0` in the default container env for dotnet images. |
| D-G3 | **P1** | **`madvise(MADV_DONTNEED)` is `fill(0)` of the host-visible bytes.** (a) Writing zeros *touches every page*: untouched committed pages become resident, so a Go/jemalloc/Java "release 1 GiB" call **allocates 1 GiB** instead of freeing it, and takes ~0.3 s. (b) Requires the whole range PROT_WRITE and one VMA chain, otherwise silently does nothing. (c) Wrong for private *file-backed* pages (must re-read the file, not zero). (d) `a[1]` is not page-rounded (tail of last page keeps data). (e) Unmapped range must be ENOMEM. (f) MADV_FREE/REMOVE/WIPEONFORK/DONTFORK/KEEPONFORK return 0 with no effect (WIPEONFORK matters: OpenSSL/glibc RNG state is duplicated into the child). | sys.rs:1071-1083 | §2.4 |
| D-G4 | **P1** | **mprotect(PROT_EXEC) linear-sweeps whatever range it is given, including stack and JIT/anonymous memory.** Data that decodes as `0F 05` (JIT constant pools, double constants, the live *stack* when `_dl_make_stack_executable` runs `mprotect(stack, RWX)`) is patched → silent corruption. Also quadratic cost for W^X JITs that flip pages one at a time. (= ISSUES D3, but the exposure is larger than "data in .text".) | sys.rs:520-537; rewrite.rs:238-243 | §2.2 policy by origin |
| D-G5 | **P1** | **The rewrite step strips PROT_EXEC from pages other threads may be executing.** `mprotect` does `protect(addr,len,RW)` over the *whole* range before rewriting when `!check(.., PROT_EXEC)` (i.e. when any page lacks X). A thread running in an already-executable page of that range gets an instant DEP access violation → spurious SIGSEGV. | sys.rs:525-534 | §2.2: only touch the sub-ranges that were not X; patch under PAGE_EXECUTE_READWRITE |
| D-G6 | **P1** | **mmap hints outside the arena are ignored and `MAP_32BIT` is ignored.** Non-fixed hint is honoured only inside the 1 TiB arena; everything else goes top-down at ~0x10ff_xxxx_xxxx. Breaks: LuaJIT without GC64 (OpenResty images; `mmap_probe` insists on <2 GiB/`MAP_32BIT`), JVM zero-based compressed oops (falls back to slower non-zero-based), Go's arena hints (works by fallback), anything probing "near X" (LuaJIT mcode needs ±2 GiB of its own text — works only because libs also live in the arena). | mem.rs:424-432; sys.rs:415 (flags) | §2.8 |
| D-G7 | **P1** | **All RW anonymous memory is committed eagerly** (`MEM_COMMIT` at mmap). Windows charges *commit* (RAM+pagefile). `MAP_NORESERVE` RW reservations of tens of GiB–TiB (ASAN shadow, GraalVM native-image heaps, some allocators/`retain`, ZGC multi-mapping) fail with ENOMEM where Linux's heuristic overcommit succeeds, and a few GiB of sparse RW memory exhausts the commit limit long before RSS matters. Also: the arena is only 1 TiB (`ARENA_SIZE`), so any >1 TiB mapping is ENOMEM. | mem.rs:22, 193-199, 434-436 | §2.7 lazy commit |
| D-G8 | **P1** | **MAP_PRIVATE file mappings are eagerly `read()` into committed RW memory** (and PROT_EXEC ones are then swept). A 4–70 GiB mmapped model/DB (`llama.cpp`, ClickHouse, Lucene `MMapDirectory` with private maps) = read + commit all of it. | sys.rs:476-503 | §2.6 FILE_MAP_COPY views |
| D-G9 | P2 | `mprotect` over a range mixing shared and private VMAs: the private parts are **not changed on Windows but their `Vma.prot` is overwritten** (metadata ≠ reality; later `check()`/fork/maps lie). Worse than the "non-atomic" wording of D2. | mem.rs:508-518 | §2.1 (single code path) or loop per VMA |
| D-G10 | P2 | `mremap`: `MREMAP_FIXED` → EINVAL, `MREMAP_DONTUNMAP` ignored, `old_len==0` (duplicate a shared mapping) wrongly takes the "grow" path, shared growth ENOMEM, move = alloc+copy+unmap (2× peak memory for big realloc'd blocks; races with other threads reading the old range). | sys.rs:1063-1069; mem.rs:638-676 | §2.1, §2.5 |
| D-G11 | P2 | `msync` and `mincore` are `ok(0)`. `mincore` leaves the user vector **unwritten** (libunwind's `validate_mem`, vmtouch, some allocators read garbage); `msync(MS_SYNC)` flushes nothing (durability of mmapped DBs, LMDB `MDB_NOSYNC` off). `mlock/munlock/mlockall/munlockall/mlock2` fall through to ENOSYS (gpg, Vault, OpenSSL secure heap, Redis print warnings or abort). `membarrier` ENOSYS (CoreCLR falls back). | sys.rs:1070 | §2.4 |
| D-G12 | P2 | `fork` snapshot skips the contents of PROT_NONE private VMAs (`o.u64(0)`), but Linux keeps the data of pages that were RW and later `mprotect(PROT_NONE)`d (guard-page tricks, Boehm GC, some allocators re-enable them). | fork.rs:524-527 | send committed pages via `VirtualQuery` instead of prot |
| D-G13 | P2 | Host code that reads/writes guest memory (`guest::slice*`) validates against the VMA map only. If another guest thread `munmap`s/`mprotect`s that range meanwhile (or a lazily-committed page, §2.7), the host thread takes an access violation in host code, `veh` returns CONTINUE_SEARCH (`ctx.in_guest==0`) and **the whole container dies with 0xC0000005 (=> reported as SIGSEGV)** instead of the syscall returning EFAULT. | guest.rs, cpu.rs:464 | §2.10 fixup-table copy helper |
| D-G14 | P2 | `/proc/self/maps` is not Linux-shaped: addresses not zero-padded to ≥8 digits, offset/dev/inode always `00000000 00:00 0`, shared mappings print `p` not `s`, the executable and ld.so are named `[image]` instead of their path, **every `MAP_STACK` mapping is named `[stack]`** (only the main thread's stack is), no `[vdso]`/`[vvar]`, adjacent compatible VMAs are never merged (brk growth = one `[heap]` line per call), no `/proc/self/smaps`/`smaps_rollup`, and `vm.max_map_count` must exist for Elasticsearch's bootstrap check. | lib.rs:261-272; elf.rs:53-63; sys.rs:457-461 | §2.11 |
| D-G15 | P2 | Auxv: `AT_HWCAP2=0` (Linux sets HWCAP2_FSGSBASE=2 when enabled), **`AT_MINSIGSTKSZ=2048` is smaller than our real signal frame** (`xsave_size()` ≈ 0xA80–0x2B00 + 8+304+128), and `sigaltstack` accepts ≥2048 (glibc ≥2.34 sizes `SIGSTKSZ`/`MINSIGSTKSZ` from this value, Go uses it for sigaltstack sizing), `AT_UID/EUID/GID/EGID` hard-wired 0 (wrong for `USER 1000` images: glibc `getuid` is a syscall so mostly harmless, but `AT_SECURE`-style logic and some `getauxval(AT_UID)` users break), no `AT_SYSINFO_EHDR` (D6), `AT_RSEQ_*` absent (fine), `AT_BASE = interp.lo` equals the load *bias* only if `min vaddr == 0` (use `bias`). | elf.rs:209-231; signal.rs:434, 543 | §2.11 |
| D-G16 | P2 | **PT_GNU_STACK is ignored**: stack is always RW. Binaries/libs that need an executable stack (GCC nested-function trampolines, old asm objects without `.note.GNU-stack`, `execstack -s`) crash on first jump to the stack; glibc's `dlopen` fix-up (`mprotect(stack, RWX)`) then triggers D-G4's sweep over live stack bytes. | elf.rs:185-194 | map stack RWX if PT_GNU_STACK says PF_X; never sweep stack VMAs |
| D-G17 | P2 | Stack overflow: the lowest stack page is `PROT_NONE` (NOACCESS). The kernel's exception-dispatch frame is written *below RSP* (F27); when RSP is inside/at the guard page the kernel cannot build the frame, the thread dies outright with STATUS_STACK_OVERFLOW/second-chance and the guest's SIGSEGV handler (Rust "thread has overflowed its stack" message, Java's StackOverflowError for non-banged paths) never runs. Exit status maps to 139, so only diagnostics are lost. | elf.rs:193; cpu.rs:445 | §2.3(5) accept + document |
| D-G18 | P2 | `MAP_SHARED|PROT_EXEC` on a **file** view rewrites the code *in the shared file view*, i.e. patches the file itself (a lower-layer image file shared by all containers!). `file_section()` also creates a `PAGE_READONLY` section for non-writable files so PROT_EXEC `VirtualProtect` fails (EACCES). | sys.rs:505-518; shm.rs:30-51 | refuse exec on shared file views, or COW view (§2.6) |
| D-G19 | P2 | Anonymous shared sections are created `PAGE_EXECUTE_READWRITE` with the default `SEC_COMMIT`: **the full size is charged against commit at `CreateFileMapping`** (SysV shmget of 4 GiB = 4 GiB commit). Use `SEC_RESERVE` + commit-on-touch (needs §2.7 machinery) or at least size-based fallback. | shm.rs:11-27; sysvshm.rs:140-149 | §2.7 |
| D-G20 | P2 | SysV shm: (a) `ATTACHED` is a process-global static that is **not carried by fork**, so `shmdt()` in a forked child (postgres `PGSharedMemoryDetach`) returns EINVAL; (b) `nattch` counts shmat/shmdt calls only: never decremented when a process exits/crashes, never incremented by fork inheritance (postgres's "is the old postmaster still alive" check uses `shm_nattch`); (c) `shmat` ignores the requested address and SHM_RND/SHM_REMAP; (d) `shm_segsz` reports the page-rounded size; (e) segment exists while any handle exists, not Linux's "until IPC_RMID *and* nattch==0". | sysvshm.rs:50, 180-220, 239-249 | §2.12 |
| D-G21 | P3 | `brk`: max 1 GiB above base, base right after the image (no randomisation), partial-page shrink then grow keeps stale bytes (same as Linux), RLIMIT_DATA ignored. `MAP_GROWSDOWN`, `MAP_HUGETLB`, `MAP_POPULATE`, `MAP_LOCKED` accepted and ignored (fine except GROWSDOWN users: LinuxThreads-style stacks). | mem.rs:607-634 | — |
| D-G22 | P3 | Execve/munmap/dlclose leave `ud2_sites` registered and `[syscall stubs]` VMAs allocated: a later genuine `ud2` at a recycled address is executed as a syscall instead of SIGILL; plugin-loader loops leak stub memory. | cpu.rs:210-212, 479; lib.rs:413-416 | clear on unmap (BTreeSet range remove) |
| D-G23 | P3 | Fork child keeps `[syscall stubs]`/entry-stub address constraints (`set_entry_stub_address`): if the child cannot reserve that exact page the child asserts. Works today because the child is a fresh process. | cpu.rs:206, 227-232 | — |

### 1.2 CPU translation (rewrite.rs, cpu.rs, backend.rs)

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| D-G24 | **P1** | **Async signal injection can land inside an `fs:` stub (scratch TLS slot live).** `interrupt()` treats any RIP that is not in a `MEM_IMAGE` region as guest code and redirects it. The `[syscall stubs]` windows are private memory, so a thread caught between `mov gs:[scratch], rT … mov rT, gs:[scratch]` is redirected with `rT = guest FS base` saved in the context. The signal handler (any C handler with a stack canary runs *its own* fs: stubs) overwrites the single per-thread scratch slot; on `rt_sigreturn` the interrupted stub restores `rT` from the clobbered slot → **a guest register (R11, R10, … first unused) is silently corrupted**. The comment in `interrupt` ("RIP in a stub window → Retry") is not implemented. Likelihood is low per signal, but Go's SIGURG preemption fires every 10 ms in every busy goroutine. | cpu.rs:407-443; rewrite.rs:124-190 | §2.3(4): Retry when RIP ∈ stub ranges (lock-free) — or make the scratch a stack of 2 slots / save in ctx |
| D-G25 | P2 | Windows that end in a `call` (plan_window allows the call as the instruction that reaches 5 bytes; `fs:`-operand `call [fs:..]` too) are re-encoded in the stub, so the **pushed return address is inside the stub**, not the original code. Breaks libgcc/libunwind (no FDE for stub memory → C++ exceptions through that frame), Go's stack scanning ("unexpected return pc"), gdb/backtrace(), and `ret`-address-based CFI. | rewrite.rs:56-84, 194-227 | never include a call in a window (treat as `None` → island/ud2), or emit `push orig_ret; jmp target` |
| D-G26 | P2 | A window is replaced by `E9 rel32` + `0xCC` filler. Any **indirect** control transfer into the middle of a window (jump-table target, function pointer into an interior label, landing pad, hand-written asm) executes `CC`/rel32 bytes → SIGTRAP/garbage. Only direct-branch targets and ELF `STT_FUNC` symbols are barred (stripped images have almost none). | rewrite.rs:246-257, 308-310 | §2.2(4) relocation/eh_frame/jump-table targets + int3 landing map |
| D-G27 | P1→P2 | Linear sweep over the whole PF_X segment (which for older linkers also holds `.rodata`/`.eh_frame`): data decoded as code can both **mis-patch data** and **miss real syscalls** (a desynchronised sweep never sees a `0F 05` that is a real instruction; it then executes natively, i.e. an NT syscall with a Linux number — it can reach `NtTerminateProcess` for Linux nr 44 with r10==-1…). Documented as D3; severity for stripped, hand-assembly-heavy images (OpenSSL perlasm, ffmpeg, libm) is higher than "rare". | rewrite.rs:23-25, 243-245 | §2.2 |
| D-G28 | P2 | Two-byte sites with no 5-byte window (`syscall; ret` leaf wrappers, windows blocked by branch targets) become `ud2` → every call costs a **Windows exception dispatched on the guest stack** (F27/B4) plus VEH round trip (~10–20 µs). No measurement of how many sites fall in this path per image (`RewriteStats.ud2_patched` exists; print it in the gate). | rewrite.rs:324-327; cpu.rs:479 | §2.3(2) island + `jmp rel8` |
| D-G29 | P3 | Host exit path (`winlinux_exit_to_host`) neither `cld`s nor `vzeroupper`s. Guest DF=1 at a syscall makes Rust/UCRT string code run backwards; dirty upper YMM state costs SSE/AVX transition penalties on pre-Skylake and false dependencies elsewhere. | cpu.rs:134-144, 115-131 | add `cld`+`vzeroupper` after `xsave64` |
| D-G30 | P2 | Not-a-bug-yet CPUID exposure: guest sees the host's CPUID (AVX-512/AMX/RDRAND…) because CPUID cannot be trapped in user mode on Windows; XGETBV (Windows' XCR0) is consistent so well-behaved libs stay safe, `AT_HWCAP` = CPUID.1:EDX is correct. Anything that wants to *hide* a feature (container CPU masks, Go `GOAMD64`, AMX when XCR0 lacks it) would need `cpuid` (0F A2, also 2 bytes) site rewriting like `syscall`. | backend.rs; elf.rs:209 | note only |
| D-G31 | P3 | `has_fsgsbase()` only checks CPUID; if Windows had CR4.FSGSBASE off the first `wrfsbase` faults with #UD. (Windows 10+ enables it; verify once on the target CPU generations.) | cpu.rs:324-327, 83 | startup self-test |
| D-G32 | P3 | JIT'd/generated code that *really* emits a raw `syscall` is never detected (anonymous PROT_EXEC mmaps are not swept; RWX pages are never re-scanned). I know of no mainstream JIT (V8, HotSpot, CoreCLR, LuaJIT, PyPy) that does; static-bake loaders (memfd+exec) go through the normal ELF path. The design doc already assigns full soundness to Stage 6 DBT. | sys.rs:456-462 | §2.2(5) IC safety net |

---------------------------------------------------------------------------------------------------
## 2. Designs

### 2.0 Platform facts used below (checked)

* **API availability.** `windows-sys 0.61.2` (feature `Win32_System_Memory`, already enabled) declares
  `VirtualAlloc2`, `MapViewOfFile3` (`api-ms-win-core-memory-l1-1-6.dll`) and `UnmapViewOfFile2`
  (`…-l1-1-5.dll`). The import library we really link, `windows_x86_64_gnu-0.53.1/lib/libwindows.0.53.0.a`,
  contains `__imp_VirtualAlloc2`, `__imp_MapViewOfFile3`, `__imp_UnmapViewOfFile2` (grep-verified), so
  **plain `use windows_sys::Win32::System::Memory::{VirtualAlloc2, MapViewOfFile3, UnmapViewOfFile2}` links
  with the gnu toolchain; no GetProcAddress needed.** Cost: the exe then hard-imports an API-set DLL
  and will not start on Windows < 10 1803 — the design doc already requires 1803+. (If a soft fallback is
  wanted, `GetProcAddress(GetModuleHandle("kernelbase"), "VirtualAlloc2")` as §2.2 of the design doc says.)
  `VirtualFree` with `MEM_PRESERVE_PLACEHOLDER` / `MEM_COALESCE_PLACEHOLDERS` is in kernel32.
  `NtSetInformationProcess` is **not** in windows-sys (only `NtAllocateVirtualMemory*` etc.): use
  `GetProcAddress(ntdll)` (needed only for §2.2(5)).
* **Placeholders** (MS Learn, VirtualAlloc2 / VirtualFree / MapViewOfFile3):
  `VirtualAlloc2(NULL, base, size, MEM_RESERVE|MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS)`;
  split with `VirtualFree(p, len, MEM_RELEASE|MEM_PRESERVE_PLACEHOLDER)`; merge exactly-adjacent
  placeholders with `VirtualFree(p, total, MEM_RELEASE|MEM_COALESCE_PLACEHOLDERS)`;
  replace with `VirtualAlloc2(..., MEM_RESERVE|MEM_COMMIT|MEM_REPLACE_PLACEHOLDER, prot)` (private) or
  `MapViewOfFile3(section, NULL, base, offset, size, MEM_REPLACE_PLACEHOLDER, prot, NULL, 0)` (view).
  **Replacement must cover the placeholder exactly.** For `MapViewOfFile3` *"the 64k alignment
  requirements on Offset and BaseAddress do not apply when MEM_REPLACE_PLACEHOLDER is specified"*, only page
  alignment — this is the 4 KiB trick: **views at 4 KiB-aligned addresses and 4 KiB-aligned section
  offsets**, so the `delta`/64 KiB-rounding machinery in `map_shared` disappears. Unmapping back to a
  placeholder: `UnmapViewOfFile2(process, base, MEM_PRESERVE_PLACEHOLDER)` (whole view only).
  Only data/pagefile sections can replace placeholders (not images).
* `MEM_RESET` / `DiscardVirtualMemory` leave contents **undefined** (MS Learn: "Using MEM_RESET does not
  guarantee that the range will contain zeros"; Discard: "contents … undefined", RW only). `MEM_COMMIT`
  documents *"when the caller later initially accesses the memory, the contents will be zero"*.
* **Prior art.** WSL1 avoided all of this by being a kernel driver (pico provider `lxcore.sys` owns the
  address space, so it has real 4 KiB VMAs, vsyscall/vDSO pages and Linux fault semantics) — not
  reproducible in user mode. Wine's ntdll implements the same placeholder/`MEM_REPLACE_PLACEHOLDER` API surface
  *on Linux* (its tests expect `ERROR_MAPPED_ALIGNMENT` for non-page-aligned offsets). Cygwin's `mmap`
  (64 KiB-granular, private = `VirtualAlloc`, file = `MapViewOfFile`) lives with exactly today's limits.
  I found no existing user-mode Linux-on-Windows project (box64 is Linux-host; Wine's Windows-on-Linux
  direction is the opposite one) that solves MAP_FIXED sharing; the design here is therefore original and
  **[spike]**-gated.

### 2.1 MAP_FIXED / 4 KiB shared mappings with placeholders (D-G1, D-G2, D-G9, D-G10, ISSUES D1)

**Linux semantics.** `mmap(addr, len, …, MAP_SHARED|MAP_FIXED, fd, off)` atomically replaces whatever is in
`[addr, addr+len)` with a view of the object at 4 KiB granularity; a mapping may extend past EOF (SIGBUS
only on access to pages wholly beyond EOF); `munmap` may split a mapping at any page; `mremap(MAYMOVE)`
moves/grows without copying (page tables move).
**Who depends on it:** .NET W^X, Mono, Firefox/V8 dual maps, LMDB/Lucene/RocksDB (map > file, grow later),
glibc `shm_open` + fixed remaps, Android-ish libraries, `pthread` stack caches that `MAP_FIXED` over guard
ranges (private, already ok).

**Design (incremental, ~500–700 LoC in `mem.rs`, keep the public `GuestMemory` API):**

1. *Don't convert the whole arena in one go.* Keep today's plain-`MEM_RESERVE` arena for ordinary private
   memory (it works and is fast). Add **zone B = "placeholder zone"**: a second 1–4 TiB window
   (`PH_BASE`, e.g. `0x4000_0000_0000`) reserved once as one placeholder. Everything that needs sub-granule
   sharing lives there:
   * all `MAP_SHARED` views (replaces `SHARED_BASE`);
   * *big PROT_NONE private reservations* (≥ 1 MiB — the "reserve then commit" idiom of .NET, Go,
     JVM, V8, glibc heaps): mmap(PROT_NONE) = split a placeholder, no commit.
   `GuestMemory::map` picks zone B for `prot==NONE && len>=1 MiB` and for shared; everything else zone A.
2. *Region table.* Add `regions: BTreeMap<u64, Region{end, kind}>` for zone B, `kind = Placeholder |
   Private(committed) | View{section, sec_off, access, cow}`; VMAs stay the Linux-level truth (as now). Invariant:
   every byte of zone B is in exactly one region; adjacent placeholders are coalesced lazily.
3. *Operations (all under the existing `Inner` mutex):*
   * `split(a,b)`: make `[a,b)` its own placeholder: `VirtualFree(a, b-a, MEM_RELEASE|MEM_PRESERVE_PLACEHOLDER)`
     (one call per boundary; **[spike S1]** whether a middle sub-range of a placeholder splits into 3 in one call).
   * private commit (mprotect RW on a reserved range, or MAP_FIXED private anon over it): `split` then
     `VirtualAlloc2(NULL, a, len, MEM_RESERVE|MEM_COMMIT|MEM_REPLACE_PLACEHOLDER, prot)`.
   * `MAP_SHARED|MAP_FIXED` / non-fixed shared: `split` then `MapViewOfFile3(section, NULL, a, sec_off, len,
     MEM_REPLACE_PLACEHOLDER, win_prot, NULL, 0)`. **If the target range currently belongs to a committed
     *private* region** (rare: someone MAP_FIXED-shares over live private data): "rebuild": allocate scratch,
     copy live pages out, `VirtualFree(region_base, 0, MEM_RELEASE|MEM_PRESERVE_PLACEHOLDER)` (whole region →
     one placeholder), split, re-replace the surviving pieces, copy back. O(size), almost never hit because
     the idiom reserves PROT_NONE first (nothing committed → nothing to copy).
   * `munmap`/`MAP_FIXED` over a *view* sub-range: views can only be unmapped whole, so: unmap the view to a
     placeholder (`UnmapViewOfFile2(…, MEM_PRESERVE_PLACEHOLDER)`), split, **remap the surviving pieces as new
     views of the same section at the same addresses/offsets** (data lives in the section → nothing lost).
     Concurrent access to the surviving piece sees a µs-long hole; to avoid it, do the cheap version first:
     *tombstone* (VirtualProtect NOACCESS on the removed part, as today) and perform the surgery lazily when
     another mapping wants that hole.
   * `mprotect` on views: `VirtualProtect` per page works inside a view (bounded by the section's maximum
     protection: create sections `PAGE_EXECUTE_READWRITE` for anon, `PAGE_READWRITE`/`PAGE_EXECUTE_READWRITE`
     for writable files, `PAGE_WRITECOPY` for private file views).
   * `mremap(MAYMOVE)` of a shared mapping = map the same section at the new range, unmap the old: **zero-copy
     move**, also for growth if the section is large enough (file case: after `ftruncate` the caller made a
     bigger file → create a new section). `MREMAP_FIXED` = unmap target, then the same. `MREMAP_DONTUNMAP`
     (private only) = move then re-reserve the source as zero pages. Private `mremap`: keep copy but copy
     *outside the lock* and fix the double-peak with `MEM_COMMIT` of only the grown part when in-place growth
     succeeds (already so).
4. *File shorter than the mapping (D-G1)*: split the mapping into `[view of min(len, EOF-page)] +
   [placeholder tail]`. Touching the tail raises an AV (NOACCESS placeholder) → VEH → `STOP_FAULT` →
   host loop calls `GuestMemory::fault_in(addr)`: re-query the file size; if the page is now inside the file,
   create/extend the section and `MapViewOfFile3(REPLACE_PLACEHOLDER)` over the newly valid pages (split the
   tail placeholder at the new EOF page) and **resume the instruction**; otherwise deliver `SIGBUS`
   (`si_code=BUS_ADRERR`) exactly like Linux. Sections: always `CreateFileMapping(file, PAGE_READWRITE, 0, 0, …)`
   with size 0 = current file size **at creation** — so a grown file needs a *new section* for the new range
   (cheap; both sections share pages through the cache manager since they map the same file object).
   `MAP_SHARED` on a file whose `off >= size` is the same path with an empty view part.
5. *`ftruncate` shrinking a mapped file (ISSUES D1)*: Windows returns `ERROR_USER_MAPPED_FILE`. Options:
   (a) keep a **logical size** in the overlay inode, zero the cut-off tail through the file (WriteFile zeros /
   FSCTL_SET_ZERO_DATA) and leave the physical EOF; reads/stat obey the logical size; a later grow re-extends
   from the logical size. (b) refuse (today, EIO). Recommend (a) only when a mapping exists (rare; LMDB
   never shrinks live maps, Postgres `dsm` doesn't either).
6. *Pitfalls:* placeholders are not atomic with respect to other guest threads (µs windows → use tombstones to
   shrink them); `UnmapViewOfFile2(MEM_PRESERVE_PLACEHOLDER)` needs the *exact* view base/size, so keep
   `View{base,size}` per region (today's `views` map is that); coalescing needs exact adjacency (do it in
   `unmap` after the last user leaves); the fork snapshot must carry region kinds (child re-creates
   placeholders then views at the same bases — mechanism already exists in `restore_view`); the host exe
   itself must not own pages inside the zone (reserve it at a fixed base, as `ARENA_BASE` is today).
7. *Tests:* (i) a randomized differential test: random mmap/munmap/mprotect/mremap/MAP_FIXED sequences
   against a pure-Rust model of Linux VMAs, with `VirtualQuery` cross-checks of Windows state; (ii) fixtures:
   `.NET`-style double map (memfd, RW view + RX view, write through one, execute through the other),
   `mmap` of an 8 KiB file with len 1 GiB then `ftruncate`-grow then write, LMDB-style.
   **Size:** L (1–2 weeks incl. spikes). **Priority:** P1 (unblocks .NET, LMDB-class DBs, and is the base for
   §2.7).

### 2.2 Rewriter soundness (D-G4, D-G5, D-G26, D-G27, D-G28, ISSUES D3)

**What really happens to an unpatched `syscall`.** On Windows `syscall` enters `KiSystemCall64`; `EAX & 0xFFF`
is the NT service index (bit 12/13 select the win32k table), args come from R10, RDX, R8, R9 + stack.
A Linux number in range (0–~0x1D0) invokes a *real NT service* with the guest's registers (Linux nr 44
`sendto` = `NtTerminateProcess` on some builds if R10 is −1: hypothetically fatal); out-of-range returns
`STATUS_INVALID_SYSTEM_SERVICE` in RAX. There is **no Windows equivalent of Linux's Syscall User Dispatch**,
and `ProcessInstrumentationCallback` fires *after* the syscall returned (design doc §2.3 says the same).
So every reachable `syscall` must be patched before it can execute.

**(1) Roots and function bounds from unwind data (the .eh_frame trick).** Every C/C++/Rust/asm-with-CFI function
has an FDE; `PT_GNU_EH_FRAME` (`.eh_frame_hdr`) holds a sorted table `(initial_location, fde_address)` — all
function starts and (from the FDE) their `pc_range`, without section headers or symbols, in stripped
images. arXiv 2104.03168 ("Towards Optimal Use of Exception Handling Information for Function Detection")
measures exactly this: recursive disassembly seeded by call frames gives the best coverage, extra
heuristics lower accuracy; Ghidra over-reports with FDE seeds, so treat FDEs as roots, not as proof that every
byte inside is code. Where to read it: parse the 4-byte-encoded table (`DW_EH_PE_datarel|sdata4`, version 1)
by hand (~80 LoC) or use `gimli` (pure Rust, MIT/Apache; no C, no raw-dylib). Go binaries have no `.eh_frame`:
seed from `runtime.pclntab` (magic `0xfffffff1/0xfffffffa/0xfffffffb`, functab of entry offsets;
scan PT_LOAD R segments for the magic) — Go statically embeds raw `SYSCALL`s in `syscall.RawSyscall6`,
`runtime.sys*` asm. Additional roots: `e_entry`, `DT_INIT/FINI`, `DT_INIT_ARRAY/FINI_ARRAY/PREINIT_ARRAY` contents,
PLT slots (`DT_JMPREL`), `STT_FUNC` symbols (already collected), **every R_X86_64_RELATIVE/IRELATIVE/GLOB_DAT
addend and 8-byte `.data.rel.ro`/`.init_array` value that lands in an exec segment** (function pointers, vtables)
and `lea r,[rip+X]` targets in decoded code.

**(2) Decode by recursive descent inside FDE bounds** instead of one linear sweep over the PF_X segment.
Algorithm (new `rewrite::analyze(image) -> Analysis{insns, targets, unverified}`):
queue ← roots; pop `ip`; decode until `ret/jmp/ud2/hlt/int3`; direct `jcc/jmp` targets inside the same FDE
are queued, targets in another FDE are tail calls (= roots); `call` queues its target and continues (noreturn
fall-through is bounded by the FDE end, so garbage is bounded); a recognised jump table
(`lea r,[rip+tbl]; movsxd r2,[r+i*4]; add r2,r; jmp r2` with a preceding `cmp i,N; ja`) queues its N targets; an
unresolved `jmp reg` makes the rest of that FDE range "reachable by linear decode" (still bounded).
Every `0F 05` byte pair in the range is classified **verified** (decoded as an instruction start: patch),
**operand byte** (inside a decoded instruction: ignore), or **unverified** (not reached): leave *unpatched*
and count it (stats + debug log). Rationale: random `0F 05` in data has probability 2^-16 per byte, a real
unreachable syscall is practically nonexistent, so wrongly patching data is the worse error. `rewrite_region_with`
keeps its signature; the current linear sweep stays as the fallback when no FDE/pclntab exists.
Also feed this to **`plan_window`**: the target set now includes the relocation/jump-table/landing-pad
targets, closing most of D-G26. `.eh_frame` LSDA landing pads (call-site table) are further roots.

**(3) Make the remaining holes safe instead of fatal:**
   * *Mid-window landing* (D-G26): fill the window tail with `int3` (as now) **and** record `window →
     [(orig_ip, stub_ip)]` (the BlockEncoder already knows instruction offsets in the stub). On `EXCEPTION_BREAKPOINT`
     whose RIP is inside a recorded window, the host loop (not the VEH) sets `rip = stub_ip(orig_ip)` and resumes:
     executes the rest of the window from its stub copy. One exception per such landing, no corruption.
   * *Windows ending in a call* (D-G25): drop `Call` from the allowed terminal instruction in `plan_window`
     (`flow_control == Call` ⇒ `None`), so the site goes to the island path below. For `call [fs:…]` emit
     `push <orig_next_ip>; jmp [rT+d]` (pre-restore rT first via a second scratch) or leave it to the VEH repair.
   * *ud2 fallback (D-G28):* before choosing `ud2`, look for a **5-byte island** — padding (`0x90`, `0xCC`,
     `66 90`, `0F 1F …`) not inside any decoded instruction and not a target — within ±127 bytes; write
     `E9 stub` into the island and turn the 2-byte `0F 05` into `EB rel8` (same length, no exception, no
     displaced instructions, return address `site+2`). Alignment padding after `ret` is nearly always within
     range for libc/musl wrappers. Print the new `ud2_patched` count per image in `init.ps1 -Stage N` to get
     a baseline first.
   * *Patch atomicity (D-G5):* patch sub-ranges (page runs that were not X before the call) with
     `PAGE_EXECUTE_READWRITE`; never `protect(RW)` pages that are or may be executing. When patching code a
     thread could already be running (second `mprotect(PROT_EXEC)` on a previously X page), write `CC` to the
     first byte, the tail, then the first byte (standard cross-modifying-code order) and `FlushInstructionCache`.

**(4) Origin policy (D-G4/D-G16/D-G32).** Decide per *VMA origin*, not per call:
   * file-backed or ELF-image VMAs (ld.so/libs, executables, memfd-exec): full analysis above;
   * `[stack]`, anonymous RW→RX transitions (JIT W^X flips), RWX anon: **do not sweep** (no ud2, no jmp patch);
   * anon exec pages that begin with an ELF header or that a program loaded by `read()` into RW memory and
     then flipped (custom loaders): sweep only if the first page carries `\x7fELF` or the call comes via the
     "loader" path; otherwise treat as JIT.
   Known JITs (V8, HotSpot, CoreCLR, LuaJIT, PyPy) do not emit raw syscalls (**unverified claim**; confirmed
   only by their use of libc/ntdll-equivalent entry points). That removes the false-positive corruption *and*
   the O(n) re-sweeps on every W^X flip.

**(5) Safety net for what slips through: `ProcessInstrumentationCallback`.** Set once at startup:
   `NtSetInformationProcess(GetCurrentProcess(), ProcessInstrumentationCallback(0x28), &{Version:0, Reserved:0,
   Callback:addr}, 16)`. Facts (cirosec "Windows Instrumentation Callbacks" part 4, reversed
   `NtSetInformationProcess`): the kernel stores the callback in `KPROCESS`; on each syscall return RIP is replaced
   with the callback, **R10 = original return address, RCX = callback address**; setting it on *another* process
   needs `SeDebugPrivilege`, own process is allowed without; with CFG the target must be a valid call target and
   cannot be reset to null later. The callback must preserve every register, finish with `jmp r10`, and guard
   recursion with the TEB fields (`InstrumentationCallbackDisabled`, previous Pc/Sp; **offsets are build-specific:
   read them with WinDbg `dt nt!_TEB` through the installed mcp-windbg before coding — [spike S4]**).
   Body: `if r10 ∈ guest VMA ranges (not our exe, not ntdll/win32u) { record(r10,rax) ; if STRICT { abort-with-message } }`.
   It *cannot prevent* the stray NT service from running (kernel executed it already); its job is to convert a
   silent corruption into a loud, attributable failure in CI (`init.ps1` stages should run with STRICT) and to
   count leaks in production. Cost: one extra jump per Windows syscall return (negligible). EDR/debuggers that
   also install an IC conflict: set only if `NtQueryInformationProcess` cannot be used to read it back —
   cirosec notes class 0x28 is not queryable; just try `NtSetInformationProcess` and log failure.

**(6) JIT code that does emit `syscall` / strict mode (optional, only if (5) ever fires in real images):**
   W^X tracking by page flips. Map every guest page that is PROT_EXEC|PROT_WRITE as *PAGE_EXECUTE_READ* in
   Windows; the guest's first write faults (AV write) → VEH → `STOP_FAULT` → host loop marks the page dirty and
   flips to `PAGE_READWRITE`; the next instruction *fetch* faults (AV exec) → host loop runs the §2.2(2)
   descent from the faulting RIP (a known instruction boundary) over the dirty page(s), patches verified
   sites, flips to `PAGE_EXECUTE_READ`. Exact analogue of QEMU-user/Valgrind SMC handling. Cost: two
   exceptions per code-patch cycle; HotSpot inline-cache patching would thrash — make it opt-in per VMA name.
   **Size:** (1)–(3) M–L (4–6 days, needs eh_frame_hdr parser, jump-table recogniser, island search, ip-map);
   (4) S (hours); (5) S–M (1–2 days incl. spike); (6) L, defer. **Priority:** (4) and D-G5 now (P1);
   (3) islands + landing map next; (1)(2) before more complex images (OpenSSL-heavy, ffmpeg).

### 2.3 Exceptions without corrupting the guest stack (F27, B4, D-G24, D-G28)

**What Windows does.** For any user-mode exception the kernel builds the dispatch frame **on the thread's
current user stack, below RSP** and enters `ntdll!KiUserExceptionDispatcher`. Layout (ReactOS
`KUSER_EXCEPTION_STACK`, mirrors NT): `CONTEXT` at the lowest address (RCX at entry), then
`EXCEPTION_RECORD` (RDX), an alignment qword, `MACHINE_FRAME` (return RIP/CS/EFLAGS/RSP/SS). A Wine developer's
measurement of real Windows: at dispatcher entry **`RSP = context->Rsp − 0x710` regardless of how the
exception was raised** (i.e. frame ≈ 1.8 KiB without XSTATE; kernel-provided CONTEXT_EX/XSTATE adds the
vector state: CPUID.0xD.0:EBX bytes, ≈ 0x340 AVX, ≈ 0xA80 AVX-512, more with AMX). F27 measured 2–5 KiB.
F3 measured the 128-byte Linux red zone as *surviving*, consistent with the frame starting well below RSP
(I could not find primary documentation for the red zone; keep F3's test as a regression).
There is no per-thread exception stack (IST) for user mode, no `sigaltstack` equivalent, and nothing in
`SetThreadStackGuarantee` helps: **the only lever is where RSP points when the fault happens.**

Options, in order of value:

1. **Make hardware exceptions rarer** (the only complete fix for Go): ud2 sites → islands (§2.2(3)); `fs:`
   repairs already gone (D31); lazy commit must **not** use faults on hot stacks (§2.7: commit in ≥64 KiB
   chunks, pre-commit the top of every stack); async signals already use RIP redirect (D30).
2. **Headroom guarantee for stacks we create** (main stack, `MAP_STACK`/`clone` thread stacks, sigaltstack
   regions): ensure ≥ `0x1000 + xsave_size + 4 KiB` bytes of *committed* writable memory below the lowest
   page that the guest can use as stack. For the main stack: map `STACK_SIZE + 16 KiB`, expose only the upper
   part as `[stack]`, keep the lowest 16 KiB RW but not listed in maps. (Go goroutine stacks and JVM
   stacks are mapped by the guest runtime; JVM stack banging gives ≥ 20 pages of headroom, HotSpot's
   `StackShadowPages`, which is why JVM safepoint/implicit-null-check SIGSEGVs are already safe.)
3. **Handle faults on the host stack**: already true *after* the VEH (`winlinux_fault_entry` immediately jumps
   to `host_rsp`); the VEH itself must stay tiny: no allocation, no locks that a guest thread can hold, no
   `RwLock` read (cpu.rs:479 takes `ud2_sites.read()` on the guest stack — make it a lock-free open-addressed
   table or a sorted array behind an `AtomicPtr` snapshot).
4. **Fix D-G24** (async redirect inside a stub): keep `[syscall stubs]` windows in a lock-free list
   (`static STUBS: [AtomicU64; N]` of (lo,hi)); in `interrupt()` if `lo<=rip<hi` or `rip` is in the entry-stub
   page, return `Kick::Retry`. Do **not** take `GuestMemory`'s mutex there: the target thread is suspended and may
   hold it (deadlock). Alternative that removes the need: give each fs: stub a stack-free two-slot save
   (`scratch`, `scratch2`) and have the signal-frame builder save/restore `scratch` in the sigframe.
5. **Stack overflow (D-G17):** no fix without hooking; accept, document, keep exit-status 139.
6. **Measurement before any redesign [spike S3]:** a fixture that fills 16 KiB below RSP with a pattern, sets RSP
   to the top of that buffer, raises an AV, returns from the VEH, then reports the lowest clobbered byte for
   each XCR0 configuration (SSE/AVX/AVX-512). Pin the numbers in `HANDOFF.md` F27.
Not viable: single-step/TF traps (same dispatch), hooking `KiUserExceptionDispatcher` (frame already
written by the kernel), running the guest on a separate "shadow" stack (guest pointers to locals would
dangle). Full removal belongs to the Stage-6 DBT (software memory checks, no hardware faults for nil derefs).
**Size:** items 1(partially) 3 4 = S–M; 2 = S; spike = S. **Priority:** D-G24 P1 (one-day fix), rest P2.

### 2.4 madvise / msync / mlock / mincore (D-G3, D-G11, ISSUES D4, D5)

* **`MADV_DONTNEED` (and `MADV_FREE`, `MADV_REMOVE` on private anon):** `GuestMemory::discard(addr,len)`:
  for each VMA piece in `[page_down(addr), page_up(addr+len))` (ENOMEM if any gap, but still process the rest,
  as Linux does): private, `prot != NONE` → per `chunks()` range `VirtualFree(a, b-a, MEM_DECOMMIT)` then
  `VirtualAlloc(a, b-a, MEM_COMMIT, win_prot(vma.prot))` — guaranteed zero on next access and **returns the
  physical pages to the OS**. Private *file-backed* → decommit/recommit then re-read from the file (`pread` into the
  page, or `FILE_MAP_COPY` views §2.6 where `VirtualFree(MEM_DECOMMIT)` isn't allowed: unmap+remap the view).
  Shared views: no-op (Linux keeps shmem/file contents). Race: another thread touching the range between the two
  calls gets a spurious AV (µs window) — acceptable (Linux programs must not use pages they are discarding; Go's
  scavenger and jemalloc hold the range exclusively); shrink the window by sorting recommit first for
  ranges ≥ 64 MiB (do it in 2 MiB slices). `MADV_FREE`: `DiscardVirtualMemory` is *allowed* (contents undefined is
  legal for MADV_FREE and Go/jemalloc treat freed pages as needing zeroing) but only works on `PAGE_READWRITE`;
  use it when the VMA is RW, else fall back to decommit/recommit. `MADV_WIPEONFORK`: record the VMA flag; the
  fork snapshot sends zeros for it. `MADV_DONTFORK`: flag; snapshot skips the VMA (child gets an unmapped hole).
  Unknown advice → EINVAL; unmapped ranges → ENOMEM. Size: S. **P1.**
* **`msync`:** for each shared VMA in range: `FlushViewOfFile(base, len)`; for `MS_SYNC` also
  `FlushFileBuffers(file)` — add `file: Option<HANDLE>` (a duplicated file handle) to `View`. Private → 0.
  `MS_ASYNC|MS_INVALIDATE` = no-op. `EBUSY` never. Size: S. P2 (durability).
* **`mlock/mlock2/mlockall/munlock*`:** return 0 and keep `locked_bytes` for `VmLck` in `/proc/self/status`.
  `VirtualLock` fails above the process minimum working set (default ~200 pages) with
  `ERROR_WORKING_SET_QUOTA`, which would turn gpg/Redis warnings into hard failures; the guarantee ("never swapped")
  is meaningless inside a container that also runs on a pageable host. `munlock` of an unlocked range = 0. Size: XS. P2.
* **`mincore(addr,len,vec)`:** ENOMEM for an unmapped range; else write 1 per page (all resident) — or
  `QueryWorkingSetEx` (`VirtualAttributes.Valid`) for fidelity. Size: XS. P2.
* **`membarrier`** (nr 324): `MEMBARRIER_CMD_QUERY` → bitmask of PRIVATE_EXPEDITED, `…_PRIVATE_EXPEDITED`
  → `FlushProcessWriteBuffers()`. Size: XS. P3 (CoreCLR falls back to an mprotect trick today).

### 2.5 mremap (D-G10)

Linux: `MREMAP_MAYMOVE` (move allowed), `MREMAP_FIXED` (to `new_addr`, implies MAYMOVE, unmaps the target),
`MREMAP_DONTUNMAP` (leave the source mapped as zero-fill, anon private only). Design: shared/file views via §2.1
zero-copy; private memory: reserve the destination (`map(noreplace)` of `new_len`), copy only the *committed*
pages of the source (VirtualQuery runs), then `unmap` old. `old_len==0` with a shared mapping = new view of the
same section (duplicate). Order of checks as in `mm/mremap.c`: EINVAL for unaligned/ new_len==0 / overlap with FIXED,
EFAULT for unmapped old range, ENOMEM if no space. Size: M (after §2.1). P2. glibc `realloc` of mmapped chunks and
jemalloc huge reallocs are the callers.

### 2.6 Private file mappings as lazy copy-on-write views (D-G8, D-G18)

`MAP_PRIVATE` of a host-backed overlay file: `CreateFileMapping(file, PAGE_WRITECOPY…)` (or `PAGE_READONLY` +
`FILE_MAP_COPY` in `MapViewOfFile3(…, PAGE_WRITECOPY)`), mapped into zone B (§2.1) with `MEM_REPLACE_PLACEHOLDER`
(or `MapViewOfFileEx` at a 64 KiB-aligned base in the current shared window, with the existing `delta` trick).
Pages are demand-loaded and shared until written; no commit charge until written (copy-on-write charge).
Tail beyond EOF inside the last page: Windows zero-fills the page tail ✓ (Linux semantics). Larger offset
alignment: only page alignment under REPLACE_PLACEHOLDER. Exec: `PAGE_WRITECOPY → PAGE_EXECUTE_WRITECOPY`
for libs the rewriter must patch: the patch writes to *private copies* (COW), not the file (fixes D-G18). Fork: the
snapshot simply reads the memory (COW pages are private data) as for private anon; unmodified pages could
share the *file* view in the child (optimisation: record `(file, offset)` and re-map instead of sending bytes — ~10×
smaller snapshots for libc/libstdc++; currently every non-zero page of every library is streamed).
`madvise(DONTNEED)` on such a view = unmap/remap the page range. Size: M. **P1** for model-serving/DB images,
and a large `fork` speed-up (B1).

### 2.7 Lazy commit / MAP_NORESERVE / overcommit (D-G7, D-G19, D-G21)

Linux: heuristic overcommit refuses only "obvious" overcommits; `MAP_NORESERVE` skips accounting; memory costs
RSS only when touched. Windows: commit is charged at `MEM_COMMIT` and the limit is RAM+pagefile (and the
job's `ProcessMemoryLimit` once F1 is done — which is exactly what `--memory` should hit).
Design: a VMA flag `lazy`. For RW private anonymous mappings with `MAP_NORESERVE`, or whose `len >= LAZY_MIN`
(say 256 MiB) and not `MAP_POPULATE`, or any RW mapping that failed `MEM_COMMIT` with ENOMEM *and* has
`MAP_NORESERVE`: **reserve only** (placeholder in zone B, or plain `MEM_RESERVE` in the arena = already reserved).
Faults: an AV on a reserved page inside a `lazy` VMA is caught by the VEH, routed (`STOP_FAULT`) to the host loop,
which calls `GuestMemory::fault_in(addr, access)`: `VirtualAlloc(page_down(addr) .. +CHUNK, MEM_COMMIT, prot)`
with `CHUNK = 64 KiB…2 MiB` (grows with fault count; fewer exceptions = less F27 exposure) and resumes the same
instruction. Host-side accessors (`check()`) must `ensure_committed(range)` before returning the slice (see §2.10);
`discard()` just decommits; fork's `write_snapshot` iterates committed runs only (`VirtualQuery`, `State==MEM_COMMIT`),
not the whole VMA. Also raise `ARENA_SIZE` to cover ASAN/ZGC-sized requests *only as a placeholder in zone B*
(e.g. 32 TiB reserve is free: no commit, only page-table-free VA). Pagefile-backed shared memory: create
anon sections with `SEC_RESERVE` and commit views on fault the same way (SysV shm of GiB). Pitfall: a lazily
committed page that cannot be committed (commit limit hit) → deliver `SIGBUS`/OOM-kill semantic: exit 137 after
printing "out of memory" like the kernel OOM killer (never a hang). Size: M. **P1** (JVM/.NET large-heap, ASAN, GraalVM).

### 2.8 Honouring address hints and MAP_32BIT (D-G6)

Rules to implement in `GuestMemory::map` (non-fixed): (1) if `hint` is page-aligned (round down), non-zero and
`[hint, hint+len)` is free in the VMA map, *try to reserve that exact range* (`ensure_reserved`, which is
`VirtualAlloc(MEM_RESERVE)` at the 64 KiB-rounded base — fails cleanly when Windows owns it) and use it, wherever
it is (arena or not); otherwise fall back to top-down. (2) `MAP_32BIT`: search `[0x4000_0000, 0x8000_0000)` bottom-up (Linux
searches the first 2 GiB above `mmap_min_addr`/ex-brk). (3) `map_near` keeps its current job for stubs. Pitfall:
every distinct 64 KiB granule outside the arena costs one `VirtualAlloc` and an entry in `extra`; coalesce and
release granules whose VMAs are all gone (today they are never freed — a leak for Go-style hint probing
loops, which `mmap`+`munmap` many 64 MiB probes). Fixes LuaJIT/OpenResty, JVM zero-based oops, keeps Go on its
preferred arena hints. Size: S. **P1/P2.**

### 2.9 mmap flag validation (D-G1)

`flags & 3`: 0 → EINVAL; 3 (`MAP_SHARED_VALIDATE`) → shared, and unknown flag bits → EOPNOTSUPP; `MAP_SYNC`
(0x80000) only with SHARED_VALIDATE on DAX → EOPNOTSUPP; `MAP_FIXED_NOREPLACE` on old kernels is a hint — we
implement the new behaviour. `len` overflow (`addr+len` wrap) → ENOMEM/EINVAL. Size: XS. P3.

### 2.10 Host access to guest memory without crashing (D-G13)

Linux's `copy_from_user` uses an exception table. Equivalent: all host reads/writes of guest memory go through
a few `global_asm!` functions (`winlinux_copy_in/out/clear/strlen`) whose code range is registered; the VEH,
before the `in_guest` test, checks `Rip ∈ [copy_start, copy_end)` and AV: sets `Rax = EFAULT_MARKER`,
`Rip = fixup_label`, returns `CONTINUE_EXECUTION` (works on the host stack, so no F27 concern). `guest::slice()`
returning `&[u8]` (zero-copy) can stay for hot paths guarded by `check()` + `ensure_committed`, but any
multi-syscall-length borrow (read/write loops) should use the copy helpers. Same hook gives lazy commit
(§2.7) for host-side touches: VEH commits instead of failing. Size: M. P2.

### 2.11 `/proc/self/maps`, auxv, stacks, vDSO (D-G14, D-G15, D-G16, ISSUES D6)

* **maps** (`Process::proc_info`): `format!("{:08x}-{:08x} {perm} {off:08x} {dev} {ino} {name}")` with
  `perm[3] = 's'` for shared views, offsets/dev/ino from the backing file (store `(dev,ino,off)` in `Vma`
  when mapping files), the path column padded to column 73, merge adjacent VMAs with identical
  (prot, name, shared, file, offset-continuity), name the main executable and interpreter by path (not
  `[image]`; keep `[image]` internally), `[stack]` only for the main stack, `[heap]` for brk, `[vdso]`,
  `[vvar]`. Add `/proc/self/smaps` (Size/Rss from `VirtualQuery`/`QueryWorkingSetEx`) and `smaps_rollup`;
  provide `/proc/sys/vm/{max_map_count=262144,overcommit_memory=1 or 0,swappiness}` and
  `/proc/sys/kernel/{randomize_va_space,shmmax,shmall,shmmni}`. Size: S–M. P2.
* **auxv:** `AT_HWCAP2 = 2` (FSGSBASE) when `has_fsgsbase()`, `AT_MINSIGSTKSZ = xsave_size() + 8 + 304 + 128 + 64`
  (and `sigaltstack` minimum the same), `AT_UID/EUID/GID/EGID` from the real credentials passed to
  `build_stack`, `AT_BASE = interp.bias`, `AT_SYSINFO_EHDR` (below). Size: XS.
* **PT_GNU_STACK:** parse `PF_X`; absent header ⇒ Linux's READ_IMPLIES_EXEC personality for the *stack* only
  (map RWX). PT_TLS needs nothing (ld.so / static libc do it with `arch_prctl`).
* **vDSO + vvar (D11).** Linux ABI: `AT_SYSINFO_EHDR` points at an ELF shared object whose symbols
  `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`, `__vdso_getcpu` (and `clock_getres`) carry symbol
  version `LINUX_2.6`; glibc, musl, Go (`vdsoauxv`/`vdsoParseSymbols`) and libgcc-style unwinders require: ELF header +
  `PT_LOAD`, `PT_DYNAMIC`, `DT_HASH` (or `DT_GNU_HASH`), `DT_SYMTAB`, `DT_STRTAB`, `DT_VERSYM`, `DT_VERDEF`, and
  `PT_NOTE`; optionally `PT_GNU_EH_FRAME` so unwinding through the vDSO works. vvar page sits just *before*
  the vDSO text (Linux layout) and is mapped read-only.
  Build the image once with rustc for `x86_64-unknown-linux-musl` (the project already builds fixtures with
  rust-lld; use `#![no_std]` + `global_asm!`, link with a linker script giving the 4 KiB layout) and
  `include_bytes!` it into `engine-cpu` (design doc §2.1(9) already plans a prebuilt 4 KiB synthetic image).
  **Clock math (no syscall):** Windows' `KUSER_SHARED_DATA` is readable from user mode at 0x7FFE0000
  (`InterruptTime` at +0x08, `SystemTime` +0x14, both 100 ns, updated every tick — fine for `*_COARSE`).
  For precise clocks use the invariant TSC (CPUID.80000007h:EDX[8]): a host thread calibrates `(tsc0, mono_ns0,
  real_ns0, mult, shift)` against `QueryPerformanceCounter` and `GetSystemTimePreciseAsFileTime` at start and
  every ~1 s, writing the vvar page under a seqlock exactly like the kernel's `vdso_data` (`seq`, `clock_mode`,
  per-clock `basetime`, `mult`, `shift`); the vDSO function does `do { s = seq; t = rdtsc_ordered(); … } while (s != seq)` with
  `ns = base + ((t - tsc0) * mult >> shift)`. If the TSC is not invariant set `clock_mode = NONE` so the vDSO
  executes a real `syscall` (which our rewriter patches — run the new image through `on_exec_mapping`).
  `getcpu`: `rdtscp` ECX is Windows-defined, not Linux's encoding → use the fallback syscall (cheap enough).
  `vvar` must be shared between fork parent and children: map it as a section view (§2.1 zone B) updated by one
  calibrator thread in the init process, or per-process calibrator (simpler; 1 thread per process). Fork child
  maps the same vDSO bytes at the same address (it is an ordinary exec VMA in the snapshot).
  Pitfalls: Go refuses a vDSO whose `DT_VERDEF` is missing; the image must be < 1 page for the 4 KiB claim,
  else 8 KiB; musl `clock_gettime` caches the symbol at startup and *falls back to `syscall` if lookup fails*,
  so a malformed image degrades silently (check with a fixture that times 10 M calls; target < 50 ns).
  Size: M. P2 (perf; Go/Node/DB heavy `clock_gettime`).

### 2.12 SysV shm lifetime and attach semantics (D-G20, ISSUES D7)

Linux semantics (shmctl(2)): `IPC_RMID` marks the segment for destruction; key becomes `IPC_PRIVATE`; the segment is
freed only when `shm_nattch == 0`; `shm_nattch` counts *attachments across all processes*, including those
inherited through `fork` (child gets the same attachments) and it drops when a process exits or `shmdt`s;
`shmat` honours `shmaddr` (`SHM_RND` rounds to `SHMLBA`=4096, `SHM_REMAP` replaces existing mappings), `shm_segsz` is
the requested size. PostgreSQL uses a tiny segment purely as a "postmaster still alive" interlock via `shm_nattch`.
Design (all in `sysvshm.rs`, small):
1. **Per-VMA tag instead of the process-global `ATTACHED`:** add `tag: u64` (0 = none, else shmid) to `Vma`;
   `shmat` sets it; `shmdt(addr)` = `vma_at(addr)` with start == addr and tag != 0 → `unmap`. Then fork
   carries it automatically (VMAs are snapshotted) and exec drops it.
2. **nattch** = live attachments, kept in the shared table: each `Seg` gets `att: [AtomicU64; 32]` of
   `(pid<<32 | gen)` entries (+ creation time of the process to defeat pid reuse); `shmat` adds, `shmdt` removes,
   fork-child startup adds (it knows its pid and the tagged VMAs), `IPC_STAT` / `SHM_STAT` / `IPC_RMID` /
   `shmget` **prune entries whose process is gone** (`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
   `GetExitCodeProcess == STILL_ACTIVE`) and return `count`. A crashed postmaster therefore stops counting.
3. **Destruction:** `IPC_RMID` closes the creator's handle and sets `SHM_DEST` in `mode` (visible in IPC_STAT, 0o1000);
   the pagefile section already lives until the last view/handle closes = "nattch==0" for free; keep the table slot
   until `nattch == 0` (free it in the prune step) rather than at once, so `shmat(id)` of a marked segment works
   as on Linux and ids are not recycled while attachments exist.
4. **shmat address:** with §2.1 zone B: `shmaddr != 0` → fixed placement (must not overlap unless SHM_REMAP →
   EINVAL), `SHM_RND` rounds down to 4 KiB; `SHM_RDONLY` already selects `FILE_MAP_READ`.
5. **IPC_STAT:** store requested size (`shm_segsz`) and the rounded size separately; `shm_cpid/lpid` as Linux pids,
   `shm_atime/dtime/ctime` ✓ already.
6. Large segments: create with `SEC_RESERVE` when ≥ 256 MiB and commit lazily (§2.7) so `shmget(4 GiB)` does not
   charge 4 GiB commit.
Size: S–M (1–2 days). P2 (needed for postgres crash-recovery/restart, `pg_ctl`, pgbouncer-style detach).

---------------------------------------------------------------------------------------------------
## 3. Recommended order

**Wave 0 — one-day fixes with no design risk (do first, all P1/P2):**
1. D-G24: Retry in `interrupt()` when RIP is inside stub windows / the entry page (lock-free range list).
2. D-G5 + D-G4: `mprotect(PROT_EXEC)` — never strip X from executing pages; skip stack and anonymous-origin ranges
   (policy §2.2(4)); fixes D-G16's stack sweep too.
3. D-G3: `madvise` rewrite (`GuestMemory::discard` = decommit/recommit; MADV_FREE/WIPEONFORK/DONTFORK; ENOMEM/EINVAL).
4. D-G11 trio: `mincore` fills the vector, `mlock*` return 0, `msync` flushes views (+ `FlushFileBuffers`).
5. D-G9 (mixed shared/private mprotect applies per VMA), D-G15 auxv fields, D-G29 `cld`+`vzeroupper`,
   mmap flag validation (§2.9), `[stack]` only for the main stack, `/proc/self/maps` formatting (§2.11).
   Also: default env `DOTNET_EnableWriteXorExecute=0` for dotnet images until §2.1 lands.

**Wave 1 — placeholder foundation (the large P1 block; start with spikes S1–S2 the same day):**
6. §2.1 zone-B placeholders: `MAP_SHARED` via `MapViewOfFile3` at 4 KiB granularity, MAP_FIXED shared, mapping
   past EOF with fault-in/SIGBUS, partial-munmap surgery with tombstones, zero-copy shared mremap, `ftruncate` logical size.
   Randomized differential test first. Unblocks D-G1/D-G2/D-G10 and everything below.
7. §2.6 private file mappings as COW views (D-G8, D-G18) — also the biggest cheap fork-snapshot win.
8. §2.7 lazy commit + §2.10 host copy helpers (they share the VEH hook) and §2.8 hints/`MAP_32BIT`.

**Wave 2 — rewriter soundness (can run in parallel with Wave 1 by a second agent; touches only `rewrite.rs`/`elf.rs`):**
9. Islands + no-call windows + int3 landing map (§2.2(3)); eh_frame_hdr/pclntab roots + recursive descent +
   relocation-derived targets (§2.2(1)(2)); print `ud2_patched` / `unverified` per image in the stage gates.
10. Instrumentation-callback leak detector in STRICT mode for CI (§2.2(5), after spike S4); SysV shm lifetime (§2.12).

**Wave 3 — perf/polish:** vDSO + vvar (§2.11), exception-frame measurement and stack headroom (§2.3, spike S3),
W^X page-flip tracking only if (5) ever reports a leak from a JIT.

**Spikes to run before coding (each ≲ 30 lines of Rust, in `crates/engine-cpu/tests/`):**
* S1: split a placeholder at 4 KiB granularity in the middle (one call vs two), `MapViewOfFile3(REPLACE_PLACEHOLDER)`
  at a non-64 KiB base and a 4 KiB section offset, `UnmapViewOfFile2(MEM_PRESERVE_PLACEHOLDER)`, coalesce.
* S2: `VirtualFree(sub-range, MEM_RELEASE|MEM_PRESERVE_PLACEHOLDER)` on part of a *private allocation* created by
  `MEM_REPLACE_PLACEHOLDER` (if not allowed, the "rebuild" path of §2.1 becomes mandatory).
* S3: exception-frame clobber measurement under SSE/AVX/AVX-512 XCR0 (§2.3).
* S4: set `ProcessInstrumentationCallback` on the current process without elevation; read the TEB field offsets
  with WinDbg (`dt nt!_TEB`); check recursion guard and register preservation.
* S5: `DiscardVirtualMemory` on a RW page then read: record (do not rely on) whether Windows returns zeros.

**Sources**
* VirtualAlloc2 — https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc2
* VirtualFree (MEM_PRESERVE_PLACEHOLDER / MEM_COALESCE_PLACEHOLDERS) — https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualfree
* MapViewOfFile3 (64 KiB rule lifted with MEM_REPLACE_PLACEHOLDER) — https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile3
* DiscardVirtualMemory — https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-discardvirtualmemory
* R. Chen, placeholders walkthrough — https://devblogs.microsoft.com/oldnewthing/20240201-00/?p=109346
* Wine placeholder/`ERROR_MAPPED_ALIGNMENT` tests — https://list.winehq.org/archives/list/wine-gitlab@list.winehq.org/thread/MBER3LHY3UIYHZASOWWMRUIYP27OZW7V
* Instrumentation callbacks (class 0x28, R10/RCX, privileges, CFG) — https://cirosec.de/en/news/windows-instrumentation-callbacks-part-4/
* Exception dispatch stack layout (`KUSER_EXCEPTION_STACK`) — https://doxygen.reactos.org/d7/def/struct__KUSER__EXCEPTION__STACK.html ; Wine thread noting the 0x710 offset from `context->Rsp` — https://list.winehq.org/archives/list/wine-devel@list.winehq.org/thread/CGWTWDNRPRDKYUOACAPCGOEADESN5T6B (page 404'd for fetch; figure taken from the search excerpt, **[spike S3]**)
* zpoline (why address-0 trampolines cannot work on Windows: lowest user VA is 64 KiB) — https://www.usenix.org/conference/atc23/presentation/yasukata
* eh_frame for function detection — https://arxiv.org/pdf/2104.03168.pdf
* WSL1 pico architecture — https://learn.microsoft.com/archive/blogs/wsl/pico-process-overview
* .NET W^X double mapping & workaround — https://startdebugging.net/2026/09/what-is-the-w-xor-x-flag-in-dotnet-and-does-native-aot-need-it/ ; QEMU-user .NET crash report — https://gitlab.com/qemu-project/qemu/-/issues/2600
* Linux man pages used for semantics: mmap(2), mremap(2), madvise(2), msync(2), mincore(2), shmctl(2), shmat(2), vdso(7), getauxval(3) (man7.org).
* Design doc sections 2.1–2.4 and HANDOFF D11/D24/D30/D31/F27 (this repo).
