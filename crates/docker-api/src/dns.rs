//! Docker's embedded DNS (127.0.0.11) for one container: names of containers on its
//! networks are answered here, everything else is forwarded to the host's servers.
//! The engine maps the container's 127.0.0.11:53 to an address of its own
//! (engine-syscalls bridge.rs `dns_ip`), so the socket itself says who is asking.
//! shortcut: UDP only; a truncated forwarded answer has no TCP retry, until needed.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const TTL: u32 = 600; // moby's
const A: u16 = 1;
#[cfg(test)]
const AAAA: u16 = 28;

/// Stops serving when dropped.
pub struct Dns(Arc<AtomicBool>);

impl Drop for Dns {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Serves `at`:53. `lookup` gets a lower-case name without its trailing dot and
/// returns its addresses, or None for a name that is not a container's.
pub fn serve(
    at: Ipv4Addr,
    upstream: Vec<String>,
    lookup: impl Fn(&str) -> Option<Vec<Ipv4Addr>> + Send + 'static,
) -> io::Result<Dns> {
    start(bind((at, 53).into())?, upstream, lookup)
}

/// The server of the container's previous run (docker restart) lets go of the address
/// only after its receive timeout.
fn bind(at: SocketAddr) -> io::Result<UdpSocket> {
    let mut tries = 0;
    loop {
        match UdpSocket::bind(at) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 30 => tries += 1,
            r => return r,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start(
    s: UdpSocket,
    upstream: Vec<String>,
    lookup: impl Fn(&str) -> Option<Vec<Ipv4Addr>> + Send + 'static,
) -> io::Result<Dns> {
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    let stop = Arc::new(AtomicBool::new(false));
    let (s, done) = (Arc::new(s), stop.clone());
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !done.load(Ordering::SeqCst) {
            // errors: the timeout, or an ICMP error for an earlier answer
            let Ok((n, from)) = s.recv_from(&mut buf) else {
                continue;
            };
            let q = &buf[..n];
            let Some((name, ty, end)) = question(q) else {
                continue;
            };
            if let Some(ips) = lookup(&name) {
                let _ = s.send_to(&answer(&q[..end], ty, &ips), from);
                continue;
            }
            let (q, s, upstream) = (q.to_vec(), s.clone(), upstream.clone());
            std::thread::spawn(move || {
                let r = upstream.iter().find_map(|u| forward(&q, u).ok());
                let r = r.unwrap_or_else(|| header(&q[..end], 2, 0)); // SERVFAIL
                let _ = s.send_to(&r, from);
            });
        }
    });
    Ok(Dns(stop))
}

fn forward(q: &[u8], server: &str) -> io::Result<Vec<u8>> {
    let to: SocketAddr = format!("{server}:53").parse().map_err(io::Error::other)?;
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.connect(to)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.send(q)?;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = s.recv(&mut buf)?;
        if n >= 2 && buf[..2] == q[..2] {
            return Ok(buf[..n].to_vec());
        }
    }
}

/// (name, type, offset after the question) of a standard one-question query.
fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    if q.len() < 12 || q[2] & 0xf8 != 0 || q[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    let mut name = String::new();
    loop {
        let len = *q.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None; // compression does not occur in questions
        }
        if !name.is_empty() {
            name.push('.');
        }
        name += &String::from_utf8_lossy(q.get(at..at + len)?).to_ascii_lowercase();
        at += len;
    }
    let ty = u16::from_be_bytes(q.get(at..at + 2)?.try_into().ok()?);
    q.get(at + 2..at + 4)?;
    Some((name, ty, at + 4))
}

/// The question `q` as the start of a response with `n` answers.
fn header(q: &[u8], rcode: u8, n: u16) -> Vec<u8> {
    let mut r = q.to_vec();
    r[2] = 0x80 | (q[2] & 1); // response, recursion desired as asked
    r[3] = 0x80 | rcode; // recursion available
    r[6..8].copy_from_slice(&n.to_be_bytes());
    r[8..12].fill(0); // no authority/additional (drops the query's EDNS record)
    r
}

fn answer(q: &[u8], ty: u16, ips: &[Ipv4Addr]) -> Vec<u8> {
    let ips = if ty == A { ips } else { &[] }; // AAAA etc.: the name exists, no data
    let mut r = header(q, 0, ips.len() as u16);
    for ip in ips {
        r.extend([0xc0, 12, 0, 1, 0, 1]); // the question's name, type A, class IN
        r.extend(TTL.to_be_bytes());
        r.extend([0, 4]);
        r.extend(ip.octets());
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_run_gets_the_address_of_the_old_one() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = s.local_addr().unwrap();
        drop(start(s, vec![], |_| None).unwrap());
        assert_eq!(bind(at).unwrap().local_addr().unwrap(), at);
    }

    fn query(name: &str, ty: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.push(0);
        q.extend(ty.to_be_bytes());
        q.extend([0, 1]);
        q
    }

    #[test]
    fn answers_container_names() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = s.local_addr().unwrap();
        let _d = start(s, vec![], |n| {
            (n == "db").then(|| vec![Ipv4Addr::new(172, 18, 0, 3)])
        })
        .unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let ask = |q: &[u8]| {
            c.send_to(q, at).unwrap();
            let mut b = [0; 512];
            let n = c.recv(&mut b).unwrap();
            b[..n].to_vec()
        };
        let r = ask(&query("DB", A));
        assert_eq!((&r[..2], r[3] & 15, r[7]), (&[0x12, 0x34][..], 0, 1));
        assert_eq!(r[r.len() - 4..], [172, 18, 0, 3]);
        let r = ask(&query("db", AAAA));
        assert_eq!((r[3] & 15, r[7]), (0, 0));
        // unknown name and no upstream: SERVFAIL
        assert_eq!(ask(&query("example.com", A))[3] & 15, 2);
        assert!(question(&[0; 5]).is_none());
        assert!(question(&query("x", A)[..14]).is_none());
    }
}
