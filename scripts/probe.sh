#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== a fork with 300 MB: one window or two halves by turns, and how large?"
new=target/release/winlinux.exe
mkdir -p v; cp $new v/now.exe
$new pull debian:bookworm-slim > /dev/null 2>&1; $new pull python:3.12-slim > /dev/null 2>&1
git config core.autocrlf false
cat > w.patch <<'P'
diff --git a/crates/engine-syscalls/src/window.rs b/crates/engine-syscalls/src/window.rs
index 71c3b06..217fb26 100644
--- a/crates/engine-syscalls/src/window.rs
+++ b/crates/engine-syscalls/src/window.rs
@@ -1,6 +1,6 @@
 //! Large runs of memory from a parent to its fork child: a section that both have for the
-//! time of the fork. The parent copies in, the child copies out, each with several threads,
-//! and neither gets a handle to read the memory of the other (D159).
+//! time of the fork. The parent copies in, the child copies out, each with several threads
+//! and both at the same time, in the two halves by turns, and neither gets a handle to read the memory of the other (D159).
 use engine_vfs::sandbox::Owned;
 use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
 use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
@@ -21,18 +21,24 @@ struct Piece {
     off: usize,
 }
 
-/// The rounds in which `runs` go through a section of `room` bytes. Both sides work them out.
+/// The rounds in which `runs` go through a section of `room` bytes, each in the half that the
+/// one before does not use. Both sides work them out.
 fn rounds(runs: &[Run], room: usize) -> Vec<Vec<Piece>> {
-    let (mut all, mut off) = (vec![vec![]], 0);
+    let (mut all, mut off, half) = (vec![vec![]], 0, room / 2);
     for &(at, len) in runs {
-        for o in (0..len).step_by(PIECE.min(room)) {
-            let n = PIECE.min(room).min(len - o);
-            if off + n > room {
+        for o in (0..len).step_by(PIECE.min(half)) {
+            let n = PIECE.min(half).min(len - o);
+            if off + n > half {
                 all.push(vec![]);
                 off = 0;
             }
             let at = at + o as u64;
-            all.last_mut().unwrap().push(Piece { at, len: n, off });
+            let place = (all.len() - 1) % 2 * half + off;
+            all.last_mut().unwrap().push(Piece {
+                at,
+                len: n,
+                off: place,
+            });
             off += n;
         }
     }
@@ -57,7 +63,7 @@ fn each(pieces: &[Piece], one: impl Fn(&Piece) -> bool + Sync) -> bool {
     !failed.into_inner()
 }
 
-/// The section, an event "the round has been copied out", and our view.
+/// The section, a semaphore that counts the rounds that have been copied out, and our view.
 struct Window {
     section: Owned,
     taken: Owned,
@@ -95,7 +101,7 @@ impl Window {
                 lo,
                 null.cast(),
             );
-            let e = CreateEventW(null, 0, 0, null.cast());
+            let e = CreateSemaphoreW(null, 0, i32::MAX, null.cast());
             Window::new(s, e, room, FILE_MAP_WRITE)
         }
     }
@@ -127,7 +133,8 @@ pub unsafe fn send(
     if runs.is_empty() {
         return Ok(());
     }
-    let room = runs.iter().map(|r| r.1).sum::<usize>().min(ROOM);
+    let room = runs.iter().map(|r| r.1).sum::<usize>();
+    let room = room.next_multiple_of(128 << 10).min(ROOM);
     let w = Window::make(room).map(|w| (give(w.section.0), give(w.taken.0), w));
     let Some((section, taken, w)) = w.filter(|w| w.0 != 0 && w.1 != 0) else {
         say(&[0])?;
@@ -137,7 +144,7 @@ pub unsafe fn send(
     for (i, round) in rounds(runs, room).iter().enumerate() {
         let hs = [w.taken.0, child];
         // SAFETY: two live handles.
-        if i > 0 && unsafe { WaitForMultipleObjects(2, hs.as_ptr(), 0, INFINITE) } != WAIT_OBJECT_0
+        if i > 1 && unsafe { WaitForMultipleObjects(2, hs.as_ptr(), 0, INFINITE) } != WAIT_OBJECT_0
         {
             return Err(std::io::Error::other("the child ended"));
         }
@@ -180,8 +187,8 @@ pub fn receive(
         if !ok {
             return Err("fork: cannot write the memory of the child".into());
         }
-        // SAFETY: a live event.
-        unsafe { SetEvent(w.taken.0) };
+        // SAFETY: a live semaphore.
+        unsafe { ReleaseSemaphore(w.taken.0, 1, std::ptr::null_mut()) };
     }
     Ok(())
 }
@@ -202,11 +209,13 @@ mod tests {
         for room in [PIECE, PIECE + 7, 4 * PIECE] {
             let r = rounds(&runs, room);
             assert!(r.iter().flatten().all(|p| p.off + p.len <= room));
+            for w in r.windows(2) {
+                let apart = |a: &Piece, b: &Piece| a.off + a.len <= b.off || b.off + b.len <= a.off;
+                assert!(w[0].iter().all(|a| w[1].iter().all(|b| apart(a, b))));
+            }
             let sum: usize = r.iter().flatten().map(|p| p.len).sum();
             assert_eq!(sum, 3 * PIECE + 8);
         }
-        let total = 3 * PIECE + 8;
-        assert_eq!(rounds(&runs, total).len(), 1); // all at once: nobody waits
     }
 
     /// Both sides in one process: what is longer than the section arrives as well.
P
sed -i 's/\r$//' crates/engine-syscalls/src/window.rs
git apply --ignore-whitespace w.patch || echo "## the patch does not apply"
for mb in 64 32 16; do
  sed -i "s/^const ROOM: usize = .*/const ROOM: usize = $mb << 20;/" crates/engine-syscalls/src/window.rs
  cargo build --release -p cli-runner 2>&1 | grep -E "^error" -A6
  cp $new v/halves$mb.exe
done
sed -i "s/^const PIECE: usize = .*/const PIECE: usize = 1 << 20;/" crates/engine-syscalls/src/window.rs
cargo build --release -p cli-runner 2>&1 | grep -E "^error" -A6
cp $new v/halves16p1.exe
ls old
for i in 1 2; do bash scripts/bench.sh old/winlinux.exe v/now.exe v/halves64.exe v/halves32.exe v/halves16.exe v/halves16p1.exe | sed 's/^/## /'; done
