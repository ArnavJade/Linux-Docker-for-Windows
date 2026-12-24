# Code of large shared libraries of the image is shown from the file (gate step
# s3-big-library, image rust:1-alpine): the compiler runs, starts others and links.
set -e
cd /tmp
cat > a.rs <<'X'
fn main() { let v: Vec<u64> = (1..=10).map(|x| x * x).collect(); println!("sum {}", v.iter().sum::<u64>()); }
X
rustc -O a.rs && ./a
