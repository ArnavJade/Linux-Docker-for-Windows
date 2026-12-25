//! Which addresses an internet socket takes: Linux's checks, in its order, and IPv4 addresses
//! for dual-stack sockets.
use crate::guest::copy;
use crate::net::{AF_INET, AF_INET6, Sock, from_win, here, to_win};
use crate::{Process, R};
use engine_abi::errno::*;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum For {
    Connect,
    Send,
}

const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// A sockaddr from the guest's memory; its first two bytes are there.
fn read(p: &Process, a: u64, len: u64) -> R<(Vec<u8>, u64)> {
    if !(2..=128).contains(&len) {
        return Err(EINVAL);
    }
    let a = copy(&p.mem, a, len as usize)?;
    let family = u16::from_le_bytes([a[0], a[1]]) as u64;
    Ok((a, family))
}

/// The address to connect or send to, in Windows terms. Empty: AF_UNSPEC (disconnect).
pub(crate) fn dest(p: &Process, s: &Sock, a: u64, len: u64, what: For) -> R<Vec<u8>> {
    let (mut a, family) = read(p, a, len)?;
    if family == 0 && (what == For::Connect || s.is_v6()) {
        return Ok(Vec::new());
    }
    if !s.is_v6() {
        if a.len() < 16 {
            return Err(EINVAL);
        }
        if family == 0 {
            a[0] = AF_INET as u8;
        } else if family != AF_INET {
            return Err(EAFNOSUPPORT);
        }
    } else {
        let only = || s.getopt(41, 26).is_ok_and(|v| v[0] != 0);
        if family == AF_INET && s.ty == 2 {
            if only() {
                return Err(if what == For::Send {
                    ENETUNREACH
                } else {
                    EAFNOSUPPORT
                });
            }
            if a.len() < 16 {
                return Err(EINVAL);
            }
            let (port, ip) = ([a[2], a[3]], [a[4], a[5], a[6], a[7]]);
            a = vec![0; 28];
            a[0] = AF_INET6 as u8;
            a[2..4].copy_from_slice(&port);
            a[8..20].copy_from_slice(&MAPPED);
            a[20..24].copy_from_slice(&ip);
        }
        if a.len() < 24 {
            return Err(EINVAL);
        }
        if a[0] as u64 != AF_INET6 {
            return Err(EAFNOSUPPORT);
        }
        let mapped = a[8..20] == MAPPED;
        // the address it was bound to, unless that is `::`
        let own = s.bound.lock().unwrap().clone();
        let own = own.filter(|b| b.len() >= 24 && b[8..24] != [0; 16]);
        let own_mapped = own.map(|b| b[8..20] == MAPPED);
        if mapped && (own_mapped == Some(false) || only()) {
            return Err(ENETUNREACH);
        }
        if !mapped && own_mapped == Some(true) {
            return Err(EAFNOSUPPORT);
        }
    }
    if s.is_echo() {
        return to_win(a); // icmp.rs does the rest
    }
    if what == For::Send && a[2..4] == [0, 0] && s.ty != 3 {
        return Err(EINVAL);
    }
    let a = here(to_win(a)?);
    let to = crate::bridge::dest(a.clone(), s.ty != 1)?;
    s.note_name(&to, from_win(a), what == For::Connect);
    Ok(to)
}

/// The address to bind to, in Windows terms.
pub(crate) fn local(p: &Process, s: &Sock, a: u64, len: u64) -> R<Vec<u8>> {
    let (mut a, family) = read(p, a, len)?;
    let (own, least) = if s.is_v6() {
        (AF_INET6, 24)
    } else {
        (AF_INET, 16)
    };
    if a.len() < least {
        return Err(EINVAL);
    }
    if family == 0 && !s.is_v6() && a[4..8] == [0; 4] {
        a[0] = AF_INET as u8;
    } else if family != own {
        return Err(EAFNOSUPPORT);
    }
    to_win(a)
}
