// Tier-2 fixture: std hello world (static musl). Exercises the loader, TLS (fs:),
// auxv, brk/mmap, write, exit_group.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("hello from linux: args={args:?}");
    let v: Vec<u64> = (0..100_000).collect();
    println!("sum={}", v.iter().sum::<u64>());
}
