//! Data that MSG_MORE and TCP_CORK (UDP_CORK) hold back. What nothing else sends, Linux sends
//! after 200 ms, on TCP: one thread of the process does that here, started with the first cork.
use crate::R;
use crate::net::Sock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock as ws;

/// What is held back at most.
const MOST: usize = 1 << 16;
/// Linux's TCP_RTO_MIN, after which its timer sends what is there.
const LATE: Duration = Duration::from_millis(200);

#[derive(Default)]
pub(crate) struct Cork {
    /// There is data. The thread clears it when it is done with the socket.
    holds: AtomicBool,
    /// The thread has it on its list.
    listed: AtomicBool,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    data: Vec<u8>,
    /// Where a datagram goes.
    to: Option<Vec<u8>>,
    /// When the first byte came, the socket (open as long as there is data) and its family.
    from: Option<(Instant, ws::SOCKET, u16)>,
}

impl Cork {
    /// Forgets the data; its socket is about to be closed. For TCP.
    pub(crate) fn clear(&self) {
        if self.holds.load(SeqCst) {
            *self.held.lock().unwrap() = Held::default();
            self.holds.store(false, SeqCst);
        }
    }

    /// The thread's part: sends what is late. When to look again?
    fn look(&self) -> Option<Instant> {
        let again = Instant::now() + LATE;
        // who has the lock is sending it, perhaps for long
        let Ok(mut h) = self.held.try_lock() else {
            return Some(again);
        };
        let (since, s, family) = h.from?;
        if since + LATE > Instant::now() {
            return Some(since + LATE);
        }
        // SAFETY: a socket that is open while it has data here (the lock is ours), the data's length.
        let n = unsafe { ws::send(s, h.data.as_ptr(), h.data.len() as i32, 0) };
        let Ok(n) = usize::try_from(n) else {
            // no room or not connected yet: later; else the next call on the socket reports it
            let e = crate::net::last();
            return matches!(e, ws::WSAEWOULDBLOCK | ws::WSAENOTCONN).then_some(again);
        };
        if let Some(t) = crate::tap::on() {
            crate::tap::sent_by(t, s, family, &h.data[..n]);
        }
        h.data.drain(..n);
        if !h.data.is_empty() {
            return Some(again);
        }
        *h = Held::default();
        self.holds.store(false, SeqCst);
        None
    }
}

/// Has the thread send what `c` holds when it is late.
fn watch(c: &Arc<Cork>, since: Instant) {
    type Entry = (Instant, Weak<Cork>);
    static LIST: OnceLock<mpsc::Sender<Entry>> = OnceLock::new();
    if c.listed.swap(true, SeqCst) {
        return;
    }
    let list = LIST.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Entry>();
        let back = tx.clone();
        std::thread::spawn(move || {
            // all wait equally long, so the first on the list is the first that is due
            for (due, c) in rx {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                let Some(cork) = c.upgrade() else { continue };
                // before the look: who corks after it must find itself off the list
                cork.listed.store(false, SeqCst);
                if let Some(due) = cork.look()
                    && !cork.listed.swap(true, SeqCst)
                {
                    let _ = back.send((due, c));
                }
            }
        });
        tx
    });
    let _ = list.send((since + LATE, Arc::downgrade(c)));
}

impl Sock {
    /// send() with `more` = MSG_MORE or a cork: keeps `buf` back if it is little, else sends it
    /// after what was kept. None: there is nothing to keep and nothing kept.
    pub(crate) fn send_corked(
        &self,
        buf: &[u8],
        flags: u32,
        more: bool,
        to: Option<&[u8]>,
    ) -> Option<R<usize>> {
        if !more && !self.cork.holds.load(SeqCst) {
            return None;
        }
        let mut held = self.cork.held.lock().unwrap();
        // shortcut: Linux sends full segments at once
        if more && held.data.len() + buf.len() < MOST {
            held.data.extend_from_slice(buf);
            if let Some(to) = to {
                held.to = Some(to.to_vec());
            }
            let from = || (Instant::now(), self.s(), self.family);
            let since = held.from.get_or_insert_with(from).0;
            self.cork.holds.store(true, SeqCst);
            if self.ty == 1 {
                watch(&self.cork, since);
            }
            return Some(Ok(buf.len()));
        }
        let mut all = std::mem::take(&mut *held);
        self.cork.holds.store(false, SeqCst);
        all.data.extend_from_slice(buf);
        let sent = self.send_all(&all.data, flags, to.or(all.to.as_deref()));
        Some(sent.map(|()| buf.len()))
    }

    /// Sends what MSG_MORE or a cork holds back.
    pub(crate) fn flush(&self) -> R<()> {
        if !self.cork.holds.load(SeqCst) {
            return Ok(());
        }
        let mut held = self.cork.held.lock().unwrap();
        let all = std::mem::take(&mut *held);
        self.cork.holds.store(false, SeqCst);
        if self.ty == 1 && all.data.is_empty() {
            return Ok(()); // the thread was faster
        }
        self.send_all(&all.data, 0, all.to.as_deref())
    }

    /// `flush` of the last close, which does not wait.
    pub(crate) fn uncork(&mut self) {
        if self.cork.holds.load(SeqCst) {
            let all = std::mem::take(&mut *self.cork.held.lock().unwrap());
            if self.ty != 1 || !all.data.is_empty() {
                let _ = self.send_now(&all.data, 0, true, all.to.as_deref());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Sock, Sock) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let s = l.accept().unwrap().0;
        use std::os::windows::io::IntoRawSocket;
        let sock =
            |s: std::net::TcpStream| Sock::wrap(s.into_raw_socket() as _, 1, 2, crate::tcp::UP);
        (sock(c), sock(s))
    }

    #[test]
    fn corked_data_goes_late_but_goes() {
        const MORE: u32 = 0x8000;
        let (a, b) = pair();
        let mut buf = [0u8; 64];
        for round in 0..3 {
            let t = Instant::now();
            assert_eq!(a.send(b"one ", MORE, false, None), Ok(4));
            assert_eq!(a.send(b"two", MORE, false, None), Ok(3));
            assert_eq!(b.recv(&mut buf, 0, true, None), Err(11), "round {round}");
            assert_eq!(
                b.recv(&mut buf, 0, false, None),
                Ok(7),
                "nobody else sends it"
            );
            assert_eq!(&buf[..7], b"one two");
            assert!(t.elapsed() >= LATE, "{:?}", t.elapsed());
        }
        // sent before the thread gets there: once, and in order
        a.send(b"one ", MORE, false, None).unwrap();
        a.send(b"two", 0, false, None).unwrap();
        assert_eq!(b.recv(&mut buf, 0, false, None), Ok(7));
        a.send(b"three", MORE, false, None).unwrap();
        a.flush().unwrap();
        assert_eq!(b.recv(&mut buf, 0, false, None), Ok(5));
        std::thread::sleep(LATE * 2);
        assert_eq!(b.recv(&mut buf, 0, true, None), Err(11));
        a.send(b"end", MORE, false, None).unwrap();
        drop(a);
        assert_eq!(b.recv(&mut buf, 0, false, None), Ok(3));
        assert_eq!(b.recv(&mut buf, 0, false, None), Ok(0));
    }
}
