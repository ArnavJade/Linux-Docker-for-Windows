# Code of large shared libraries of the image is shown from the file (gate step
# s3-big-library, image rust:1-alpine): the compiler runs, starts others and links.
# Then the fixture jit, which has a part for dynamic programs.
set -e
cd /tmp
cat > a.rs <<'X'
fn main() { let v: Vec<u64> = (1..=10).map(|x| x * x).collect(); println!("sum {}", v.iter().sum::<u64>()); }
X
# as a dynamic program it has its code changed by the loader's calls, not at the first run
rustc -O --edition 2024 --cap-lints allow -C target-feature=-crt-static /t/jit.rs -o jit
./jit
rustc -O a.rs && ./a
