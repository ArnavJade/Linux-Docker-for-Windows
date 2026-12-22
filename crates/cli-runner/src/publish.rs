//! `-p [HOSTIP:][HOSTPORT:]PORT[/tcp|udp]`: a user-space port proxy (like docker-proxy)
//! from the Windows host to the container's own loopback address (engine-syscalls
//! bridge.rs). It runs in the `winlinux run` process, so it ends with the container.
use std::collections::HashMap;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, PartialEq, Clone)]
pub struct Port {
    /// None = all interfaces, IPv4 and IPv6.
    pub host_ip: Option<IpAddr>,
    /// 0 = any free port.
    pub host: u16,
    pub guest: u16,
    pub udp: bool,
}

/// Parses one `-p` value; ranges (`8000-8002:80-82`) give several ports.
pub fn parse(spec: &str) -> Result<Vec<Port>, String> {
    let bad = || format!("invalid port mapping: {spec}");
    let (rest, udp) = match spec.rsplit_once('/') {
        Some((r, "tcp")) => (r, false),
        Some((r, "udp")) => (r, true),
        Some(_) => return Err(bad()),
        None => (spec, false),
    };
    let (rest, guest) = rest.rsplit_once(':').unwrap_or(("", rest));
    let (ip, host) = rest.rsplit_once(':').unwrap_or(("", rest));
    let ip = ip.trim_start_matches('[').trim_end_matches(']');
    let host_ip = match ip {
        "" | "0.0.0.0" => None,
        ip => Some(ip.parse().map_err(|_| bad())?),
    };
    let range = |s: &str| -> Result<(u16, u16), String> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        match (a.parse(), b.parse()) {
            (Ok(a), Ok(b)) if a <= b && a > 0 => Ok((a, b)),
            _ => Err(bad()),
        }
    };
    let (g0, g1) = range(guest)?;
    let h0 = match host {
        "" => None,
        h => {
            let (h0, h1) = range(h)?;
            if h1 - h0 != g1 - g0 {
                return Err(bad());
            }
            Some(h0)
        }
    };
    Ok((0..=g1 - g0)
        .map(|i| Port {
            host_ip,
            host: h0.map_or(0, |h| h + i),
            guest: g0 + i,
            udp,
        })
        .collect())
}

/// Windows address of the container port `to`; None = nobody has bound it, or only for
/// the container itself (127.0.0.1).
fn target(udp: bool, to: SocketAddr) -> Option<SocketAddr> {
    let IpAddr::V4(ip) = to.ip() else {
        return None;
    };
    engine_syscalls::ports::real(udp, ip, to.port())
        .filter(|&(_, loopback)| !loopback)
        .map(|(p, _)| (ip, p).into())
}

/// Opens the host side of `ports` and forwards to `to` in background threads.
pub fn start(ports: &[Port], to: Ipv4Addr) -> Result<(), String> {
    for p in ports {
        let to = SocketAddr::from((to, p.guest));
        let first = p.host_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let fail = |e: io::Error| match e.kind() {
            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied => {
                format!(
                    "Bind for {first}:{} failed: port is already allocated",
                    p.host
                )
            }
            _ => format!("Bind for {first}:{} failed: {e}", p.host),
        };
        if p.udp {
            let s = UdpSocket::bind((first, p.host)).map_err(fail)?;
            std::thread::spawn(move || udp(s, to));
            continue;
        }
        let l = TcpListener::bind((first, p.host)).map_err(fail)?;
        if p.host_ip.is_none() {
            // `localhost` resolves to ::1 first on Windows; without it clients wait for
            // the refused attempt. A host without IPv6 just has no such listener.
            let port = l.local_addr().map_or(p.host, |a| a.port());
            if let Ok(l6) = TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)) {
                std::thread::spawn(move || tcp(l6, to));
            }
        }
        std::thread::spawn(move || tcp(l, to));
    }
    Ok(())
}

fn tcp(l: TcpListener, to: SocketAddr) {
    for c in l.incoming() {
        let Ok(c) = c else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        // shortcut: two threads per connection, until thousands are open at once
        std::thread::spawn(move || -> io::Result<()> {
            let to = target(false, to).ok_or(io::ErrorKind::ConnectionRefused)?;
            let s = TcpStream::connect(to)?;
            let _ = (c.set_nodelay(true), s.set_nodelay(true));
            let (mut c2, mut s2) = (c.try_clone()?, s.try_clone()?);
            let up = std::thread::spawn(move || {
                let _ = io::copy(&mut c2, &mut s2);
                let _ = s2.shutdown(Shutdown::Write);
            });
            let (mut c, mut s) = (c, s);
            let _ = io::copy(&mut s, &mut c);
            let _ = c.shutdown(Shutdown::Write);
            let _ = up.join();
            Ok(())
        });
    }
}

/// One container-side socket per client, dropped after 90 s without an answer.
fn udp(l: UdpSocket, to: SocketAddr) {
    let l = Arc::new(l);
    let clients: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Default::default();
    let mut buf = vec![0u8; 65536];
    loop {
        // an error here is a previous reply's ICMP "port unreachable"
        let Ok((n, from)) = l.recv_from(&mut buf) else {
            continue;
        };
        let known = clients.lock().unwrap().get(&from).cloned();
        let s = match known {
            Some(s) => s,
            None => {
                let Ok(s) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
                    continue;
                };
                let Some(to) = target(true, to) else {
                    continue; // dropped, like a datagram to a closed port
                };
                let _ = s.connect(to);
                let _ = s.set_read_timeout(Some(Duration::from_secs(90)));
                let s = Arc::new(s);
                clients.lock().unwrap().insert(from, s.clone());
                let (l, r, clients) = (l.clone(), s.clone(), clients.clone());
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = r.recv(&mut buf) {
                        let _ = l.send_to(&buf[..n], from);
                    }
                    clients.lock().unwrap().remove(&from);
                });
                s
            }
        };
        let _ = s.send(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(host_ip: Option<&str>, host: u16, guest: u16, udp: bool) -> Port {
        Port {
            host_ip: host_ip.map(|i| i.parse().unwrap()),
            host,
            guest,
            udp,
        }
    }

    #[test]
    fn specs() {
        assert_eq!(parse("8080:80"), Ok(vec![port(None, 8080, 80, false)]));
        assert_eq!(parse("80"), Ok(vec![port(None, 0, 80, false)]));
        assert_eq!(
            parse("127.0.0.1:53:53/udp"),
            Ok(vec![port(Some("127.0.0.1"), 53, 53, true)])
        );
        assert_eq!(
            parse("[::1]::80"),
            Ok(vec![port(Some("::1"), 0, 80, false)])
        );
        assert_eq!(
            parse("8000-8002:80-82").unwrap()[2],
            port(None, 8002, 82, false)
        );
        for bad in [
            "",
            "x:80",
            "80:x",
            "1:2:3:4",
            "8000-8001:80",
            "80/sctp",
            "0",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn udp_and_tcp_reach_the_target() {
        use std::io::{Read, Write};
        // container port 80, served by another Windows port
        let guest = |udp, a: SocketAddr| {
            let ip = std::net::Ipv4Addr::new(127, 31, 255, 249);
            let reg = engine_syscalls::ports::register(udp, ip, 80, a.port(), false);
            (reg, SocketAddr::from((ip, 80)))
        };
        let echo = TcpListener::bind("127.31.255.249:0").unwrap();
        let (_tcp, to) = guest(false, echo.local_addr().unwrap());
        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = front.local_addr().unwrap();
        std::thread::spawn(move || tcp(front, to));
        std::thread::spawn(move || {
            let (mut c, _) = echo.accept().unwrap();
            let mut s = String::new();
            c.read_to_string(&mut s).unwrap(); // sees the client's half-close
            c.write_all(s.to_uppercase().as_bytes()).unwrap();
        });
        let mut c = TcpStream::connect(at).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        assert_eq!(s, "HELLO");

        let echo = UdpSocket::bind("127.31.255.249:0").unwrap();
        let (_udp, to) = guest(true, echo.local_addr().unwrap());
        let front = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = front.local_addr().unwrap();
        std::thread::spawn(move || udp(front, to));
        std::thread::spawn(move || {
            let mut b = [0; 16];
            let (n, from) = echo.recv_from(&mut b).unwrap();
            echo.send_to(&b[..n], from).unwrap();
        });
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.send_to(b"dgram", at).unwrap();
        let mut b = [0; 16];
        assert_eq!(c.recv(&mut b).unwrap(), 5);
    }
}
