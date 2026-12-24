#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
echo "== where is a thread that cannot be interrupted?"
python - <<'P'
import re
f = 'crates/engine-cpu/src/cpu.rs'; s = open(f).read()
s = s.replace('''            Kick::Retry
        } else {
            let (rip, r11) = (c.0.Rip, c.0.R11);''', '''            if let Some(s) = SEEN.lock().unwrap().iter_mut().find(|s| s.1 == 0 || s.0 == c.0.Rip) { *s = (c.0.Rip, s.1 + 1); }
            OUT[0].fetch_add(1, Ordering::Relaxed);
            Kick::Retry
        } else {
            OUT[1].fetch_add(1, Ordering::Relaxed);
            let (rip, r11) = (c.0.Rip, c.0.R11);''')
s = s.replace('''                true => Kick::Retry,
                false => Kick::InHost,''', '''                true => { OUT[2].fetch_add(1, Ordering::Relaxed); Kick::Retry }
                false => { OUT[3].fetch_add(1, Ordering::Relaxed); Kick::InHost }''')
s += '''
pub static SEEN: std::sync::Mutex<[(u64, u32); 200]> = std::sync::Mutex::new([(0, 0); 200]);
pub static OUT: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
'''
open(f, 'w').write(s)
f = 'crates/engine-cpu/tests/cpu_tests.rs'; s = open(f).read()
s = s.replace('''    assert!(stops > 1000, "only {stops} kicks landed");''', '''    let mut seen: Vec<_> = engine_cpu::cpu::SEEN.lock().unwrap().iter().copied().filter(|s| s.1 > 0).collect();
    seen.sort_by_key(|s| std::cmp::Reverse(s.1));
    println!("OUT stub/host {:?} armed {:?} entering {:?} inhost {:?} in {:?}, {stops} stops, entry {entry:x}", engine_cpu::cpu::OUT[0], engine_cpu::cpu::OUT[1], engine_cpu::cpu::OUT[2], engine_cpu::cpu::OUT[3], t0.elapsed());
    for (rip, n) in seen.iter().take(12) {
        // SAFETY: code that a thread was at.
        let b = unsafe { std::slice::from_raw_parts(*rip as *const u8, 16) };
        println!("RIP {rip:x} x{n} {} {b:02x?}", engine_cpu::cpu::in_stub(*rip));
    }
    assert!(stops > 1000, "only {stops} kicks landed");''')
open(f, 'w').write(s)
P
git diff --stat
cargo test --no-run -p engine-cpu 2>&1 | tail -5
one() {
  timeout 120 cargo test -p engine-cpu --test cpu_tests interrupt_never -- --nocapture > t.txt 2>&1
  echo "## $1: $(grep OUT t.txt)"; grep RIP t.txt | tr -d ', ' | sed 's/^/## /' | cut -c1-90; grep "^test\|panicked" t.txt
}
one quiet; one quiet
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
one busy
kill $busy
