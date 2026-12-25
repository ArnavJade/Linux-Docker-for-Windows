//! What the rewriter patches in real programs (F134). Not part of the gate, as it needs them:
//! unpack images with `docker export`, list their ELF files one per line, and
//! `WINLINUX_CORPUS=LIST cargo test --release -p engine-cpu --test corpus -- --ignored --nocapture`
use iced_x86::{Decoder, DecoderOptions};

/// Do the instructions from `from` on end at `to`?
fn leads(c: &[u8], from: usize, to: usize) -> bool {
    let mut d = Decoder::with_ip(64, &c[from..], from as u64, DecoderOptions::NONE);
    while (d.ip() as usize) < to && !d.decode().is_invalid() {}
    d.ip() as usize == to
}

/// The `mov eax, NUMBER` close before `c[at..]` from which a decoder reaches the `syscall` there.
fn certain(c: &[u8], at: usize) -> Option<usize> {
    let load = |k: &usize| {
        let long = matches!(c[*k..], [0x48, 0xC7, 0xC0, _, 0..3, 0, 0, ..]) && k + 7 <= at;
        long || matches!(c[*k..], [0xB8, _, 0..3, 0, 0, ..]) && k + 5 <= at
    };
    let mut all = (at.saturating_sub(48)..at).filter(load);
    all.find(|k| leads(c, *k, at))
}

/// No number is loaded in sight, but what stands around the `syscall` at `at` is what stands
/// around one: `cmp rax, -4095` or `-4096` behind it, or `mov r10, rcx` or `r8` in front.
fn likely(c: &[u8], at: usize) -> bool {
    let behind = &c[at + 2..];
    let result = matches!(behind, [0x48, 0x3D, 0 | 1, 0xF0, 0xFF, 0xFF, ..]);
    let front = &c[at.saturating_sub(12)..at];
    let fourth = [[0x49, 0x89, 0xCA], [0x4D, 0x89, 0xC2], [0x4C, 0x8B, 0xD1]];
    result || front.windows(3).any(|w| fourth.iter().any(|f| f == w))
}

#[test]
#[ignore = "needs a list of programs"]
fn system_calls_are_patched_as_they_should() {
    let list = std::env::var("WINLINUX_CORPUS").expect("WINLINUX_CORPUS: a file with paths");
    let (mut all, mut missed, mut torn, mut patched, mut doubtful) = (0, 0, 0, 0, 0);
    for path in std::fs::read_to_string(list).unwrap().lines() {
        let Ok(b) = std::fs::read(path) else { continue };
        if b.get(16) == Some(&1) {
            continue; // an object file: nobody runs it before it is linked
        }
        let read = |at: u64, out: &mut [u8]| {
            let from = b.get(at as usize..).and_then(|d| d.get(..out.len()));
            from.map(|d| out.copy_from_slice(d)).is_some()
        };
        let ranges = engine_cpu::elf::code_ranges(&read, 0, b.len() as u64);
        for (from, to) in ranges.unwrap_or_default() {
            let code = &b[from as usize..to as usize];
            let known = || engine_cpu::functions::functions(&read, from, to - from);
            let plan = engine_cpu::plan::plan(code, 0, &Default::default(), &known, None);
            patched += plan.syscalls;
            for at in 0..code.len().saturating_sub(1) {
                if code[at..at + 2] != [0x0F, 5] {
                    continue;
                }
                let covers = |&(o, n): &(u32, u8)| (o..o + n.max(2) as u32).contains(&(at as u32));
                let place = from + at as u64;
                let Some(load) = certain(code, at) else {
                    if likely(code, at) && !plan.patches.iter().any(|p| covers(p)) {
                        doubtful += 1;
                        println!("missed? {path} {place:#x}");
                    }
                    continue;
                };
                all += 1;
                match plan.patches.iter().find(|p| covers(p)) {
                    None => {
                        missed += 1;
                        println!("missed: {path} {place:#x}");
                    }
                    // the jump that replaces it must not begin inside an instruction
                    Some(&(o, _)) => {
                        let o = o as usize;
                        if !leads(code, o.min(load), o.max(load)) {
                            torn += 1;
                            println!("torn: {path} {place:#x}");
                        }
                    }
                }
            }
        }
    }
    println!(
        "{patched} system calls patched; {missed} of {all} missed, {torn} torn; look at {doubtful}"
    );
    // tables hold these bytes by chance, too: 5 of 18964 in 9240 files
    assert!(missed * 1000 <= all && torn == 0);
}
