//! What the rewriter patches in real programs (F134). Not part of the gate, as it needs them:
//! unpack images with `docker export`, list their ELF files one per line, and
//! `WINLINUX_CORPUS=LIST cargo test --release -p engine-cpu --test corpus -- --ignored --nocapture`
use iced_x86::{Decoder, DecoderOptions};

/// Is `c[at..]` a `syscall` that a decoder reaches from a `mov eax, NUMBER` close before it?
fn certain(c: &[u8], at: usize) -> bool {
    let load = |k: &usize| matches!(c[*k..], [0xB8, _, 0..3, 0, 0, ..]) && k + 5 <= at;
    (at.saturating_sub(48)..at).filter(load).any(|k| {
        let mut d = Decoder::with_ip(64, &c[k..], k as u64, DecoderOptions::NONE);
        while (d.ip() as usize) < at && !d.decode().is_invalid() {}
        d.ip() as usize == at
    })
}

#[test]
#[ignore = "needs a list of programs"]
fn no_system_call_is_missed() {
    let list = std::env::var("WINLINUX_CORPUS").expect("WINLINUX_CORPUS: a file with paths");
    let (mut all, mut missed, mut patched) = (0, 0, 0);
    for path in std::fs::read_to_string(list).unwrap().lines() {
        let Ok(b) = std::fs::read(path) else { continue };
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
            let calls = |at: &usize| code[*at..at + 2] == [0x0F, 5] && certain(code, *at);
            for at in (0..code.len().saturating_sub(1)).filter(calls) {
                all += 1;
                let covers = |&(o, n): &(u32, u8)| (o..o + n.max(2) as u32).contains(&(at as u32));
                if !plan.patches.iter().any(covers) {
                    missed += 1;
                    println!("{path} {:#x}", from + at as u64);
                }
            }
        }
    }
    println!("{patched} system calls patched; {missed} of {all} missed");
    // tables hold these bytes by chance, too: 5 of 18964 in 9240 files
    assert!(missed * 1000 <= all);
}
