//! Speed of the arm64 interpreter, not a test: `winlinux run --platform linux/arm64
//! --host-elf target/fixtures-arm64/a64bench alpine:3.20`. Milliseconds per part; the
//! sums are the same on every machine.
use std::hint::black_box;
use std::time::Instant;

/// Registers and branches only.
#[inline(never)]
fn integer(n: u64) -> u64 {
    let (mut x, mut sum) = (0x9e37_79b9_7f4a_7c15u64, 0u64);
    for i in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x & 3 == 0 {
            sum = sum.wrapping_add(x ^ i);
        } else {
            sum = sum.rotate_left(1);
        }
    }
    sum
}

/// Loads and stores: a sieve, bytes and words.
#[inline(never)]
fn memory(rounds: u32) -> u64 {
    let mut sum = 0u64;
    let mut composite = vec![0u8; 1 << 20];
    let mut primes = vec![0u32; 1 << 17];
    for _ in 0..rounds {
        composite.iter_mut().for_each(|b| *b = 0);
        let mut n = 0;
        for i in 2..composite.len() {
            if composite[i] == 0 {
                primes[n] = i as u32;
                n += 1;
                let mut j = i * i;
                while j < composite.len() {
                    composite[j] = 1;
                    j += i;
                }
            }
        }
        sum += black_box(&primes)[..n].iter().map(|&p| p as u64).sum::<u64>();
    }
    sum
}

#[inline(never)]
fn fib(n: u32) -> u64 {
    if n < 2 {
        n as u64
    } else {
        fib(black_box(n - 1)) + fib(n - 2)
    }
}

/// Calls through pointers, as an interpreter or a virtual method does.
#[inline(never)]
fn indirect(n: u64) -> u64 {
    let ops: [fn(u64, u64) -> u64; 4] = [
        |a, b| a.wrapping_add(b),
        |a, b| a ^ b,
        |a, b| a.wrapping_mul(b | 1),
        |a, b| a.rotate_left(b as u32),
    ];
    let ops = black_box(ops);
    (0..n).fold(1, |a, i| ops[(a ^ i) as usize & 3](a, i))
}

unsafe extern "C" {
    fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
}

/// This thread's CPU time: the less the other load of the machine shows the better.
fn cpu_ms() -> i64 {
    let mut t = [0i64; 2];
    // SAFETY: CLOCK_THREAD_CPUTIME_ID into a struct timespec.
    unsafe { clock_gettime(3, &mut t) };
    t[0] * 1000 + t[1] / 1_000_000
}

fn timed(name: &str, f: impl FnOnce() -> u64) {
    let (from, cpu) = (Instant::now(), cpu_ms());
    let sum = f();
    let cpu = cpu_ms() - cpu;
    println!("{name} {cpu} ms, sum {sum:x}, wall {} ms", from.elapsed().as_millis());
}

fn main() {
    timed("integer", || integer(black_box(30_000_000)));
    timed("memory", || memory(black_box(12)));
    timed("calls", || fib(black_box(30)));
    timed("indirect", || indirect(black_box(10_000_000)));
    println!("a64bench OK");
}
