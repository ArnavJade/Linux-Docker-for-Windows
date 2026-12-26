#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== F185: when does WSASendMsg refuse the source address 127.B.C.D in IN_PKTINFO with 10022?"
cat > q.rs <<'R'
use std::os::windows::io::AsRawSocket;
use std::net::{Ipv4Addr, UdpSocket, SocketAddrV4};
#[repr(C)] struct Buf { len: u32, buf: *mut u8 }
#[repr(C)] struct Msg { name: *const u8, namelen: i32, bufs: *mut Buf, count: u32, control: Buf, flags: u32 }
#[link(name = "ws2_32")] unsafe extern "system" {
    fn WSASendMsg(s: usize, m: *const Msg, f: u32, n: *mut u32, o: usize, c: usize) -> i32;
    fn setsockopt(s: usize, l: i32, n: i32, v: *const i32, len: i32) -> i32;
    fn WSAGetLastError() -> i32;
}
fn addr(ip: Ipv4Addr, port: u16) -> [u8; 16] {
    let mut a = [0; 16]; a[0] = 2; a[2..4].copy_from_slice(&port.to_be_bytes()); a[4..8].copy_from_slice(&ip.octets()); a
}
fn send(u: &UdpSocket, to: (Ipv4Addr, u16), from: Ipv4Addr, index: u32) -> i32 {
    let a = addr(to.0, to.1);
    let mut c = [0u64; 3];
    c[0] = 24; c[1] = 19u64 << 32; // level 0, IP_PKTINFO
    c[2] = u32::from_le_bytes(from.octets()) as u64 | (index as u64) << 32;
    let mut b = Buf { len: 3, buf: b"abc".as_ptr() as *mut u8 };
    let m = Msg { name: a.as_ptr(), namelen: 16, bufs: &mut b, count: 1, control: Buf { len: 24, buf: c.as_mut_ptr().cast() }, flags: 0 };
    let mut n = 0;
    match unsafe { WSASendMsg(u.as_raw_socket() as usize, &m, 0, &mut n, 0, 0) } { 0 => 0, _ => unsafe { WSAGetLastError() } }
}
fn main() {
    let any = || UdpSocket::bind("0.0.0.0:0").unwrap();
    let opt = |u: &UdpSocket, l, n, v: i32| assert_eq!(unsafe { setsockopt(u.as_raw_socket() as usize, l, n, &v, 4) }, 0);
    let mut out: Vec<String> = Vec::new();
    for ip in ["127.30.0.2", "127.17.0.2", "127.0.0.1", "127.18.3.4"] {
        let ip: Ipv4Addr = ip.parse().unwrap();
        let server = UdpSocket::bind(SocketAddrV4::new(ip, 0)).unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
        let to = (ip, server.local_addr().unwrap().port());
        let mut case = |name: &str, u: &UdpSocket, index: u32| {
            let e = send(u, to, ip, index);
            let mut b = [0; 9];
            let got = server.recv_from(&mut b).map(|r| (r.1.ip().to_string() == ip.to_string()).to_string()).unwrap_or("nothing".into());
            out.push(format!("{ip} {name} index {index}: error {e}, right sender: {got}"));
        };
        for index in [0, 1] {
            case("plain", &any(), index);
            let u = any(); opt(&u, 0, 19, 1); case("IP_PKTINFO on", &u, index);
            let u = any(); opt(&u, 0, 19, 1); opt(&u, 0, 19, 0); case("IP_PKTINFO on, off", &u, index);
            let u = any(); u.set_nonblocking(true).unwrap(); case("non-blocking", &u, index);
            let u = any(); u.send_to(b"abc", SocketAddrV4::new(to.0, to.1)).unwrap(); let _ = server.recv_from(&mut [0; 9]); case("after a plain send", &u, index);
            case("the same again", &u, index);
            let u = any(); let _ = u.send_to(b"x", "8.8.8.8:9"); case("after one to the outside", &u, index);
        }
        // a second socket with the same port on the address itself
        let u = any();
        match UdpSocket::bind(SocketAddrV4::new(ip, u.local_addr().unwrap().port())) {
            Ok(v) => { let e = send(&v, to, ip, 0); out.push(format!("{ip} bound to it: error {e}")) }
            Err(e) => out.push(format!("{ip} second socket: {e}")),
        }
    }
    let bad = out.iter().filter(|l| !l.contains("error 0")).count();
    println!("## {} cases, {bad} refused", out.len());
    for l in out { println!("{}{l}", if std::env::args().count() > 1 && !l.contains("error 0") { "## " } else { "" }); }
}
R
rustc -O --edition 2024 --target x86_64-pc-windows-gnu q.rs -o q.exe 2>&1 | grep -A5 ^error
echo "== before any container"; ./q.exe x
echo "== the interfaces"; netsh interface ipv4 show interfaces; netsh interface ipv4 show addresses | head -40
echo "== the image"; bash scripts/ci/sweep.sh -j 1 freeradius | tail -1
grep -c "not from our address" .harness/logs/sweep-freeradius.log | sed 's/^/## refused in freeradius: /'
tail -2 .harness/logs/sweep-freeradius.log
echo "== after it"; ./q.exe x
