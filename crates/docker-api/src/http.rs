//! Minimal blocking HTTP/1.1 for the Docker API: request parsing, responses, and the
//! duplex connection abstraction (TCP socket or Windows named pipe).
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
use windows_sys::Win32::System::Threading::CreateEventW;

/// A client connection. `dup` gives an independent handle for a reader thread.
pub trait Duplex: Read + Write + Send {
    fn dup(&self) -> io::Result<Box<dyn Duplex>>;
    /// End of stream for the peer (and unblocks our own pending reads).
    fn finish(&self);
}

impl Duplex for TcpStream {
    fn dup(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn finish(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

struct RawPipe(isize);
impl Drop for RawPipe {
    fn drop(&mut self) {
        // SAFETY: we own the handle; the last Arc owner closes it exactly once.
        unsafe {
            DisconnectNamedPipe(self.0 as HANDLE);
            CloseHandle(self.0 as HANDLE);
        }
    }
}

/// Server end of an overlapped named pipe. Overlapped, because a synchronous handle
/// serialises a blocked ReadFile against WriteFile on other threads (attach deadlock).
#[derive(Clone)]
pub struct PipeConn(Arc<RawPipe>);

impl PipeConn {
    pub fn new(h: HANDLE) -> PipeConn {
        PipeConn(Arc::new(RawPipe(h as isize)))
    }

    fn h(&self) -> HANDLE {
        self.0.0 as HANDLE
    }

    /// Runs one overlapped operation to completion and returns the byte count.
    pub fn io(&self, op: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
        // SAFETY: the event and OVERLAPPED are locals that outlive the operation: we
        // wait for completion (GetOverlappedResult bWait) before they go out of scope.
        unsafe {
            let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut o: OVERLAPPED = std::mem::zeroed();
            o.hEvent = ev;
            let mut n = 0;
            let started = op(&mut o) != 0 || GetLastError() == ERROR_IO_PENDING;
            let r = if started && GetOverlappedResult(self.h(), &o, &mut n, 1) != 0 {
                Ok(n)
            } else {
                Err(io::Error::last_os_error())
            };
            CloseHandle(ev);
            r
        }
    }
}

impl Read for PipeConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (h, len) = (self.h(), buf.len().min(1 << 20) as u32);
        // SAFETY: buf is valid for len bytes until `io` returns.
        match self.io(|o| unsafe { ReadFile(h, buf.as_mut_ptr(), len, std::ptr::null_mut(), o) }) {
            Ok(n) => Ok(n as usize),
            Err(e) if matches!(e.raw_os_error(), Some(109 | 233 | 995)) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl Write for PipeConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (h, len) = (self.h(), buf.len().min(1 << 20) as u32);
        // SAFETY: buf is valid for len bytes until `io` returns.
        self.io(|o| unsafe { WriteFile(h, buf.as_ptr(), len, std::ptr::null_mut(), o) })
            .map(|n| n as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Duplex for PipeConn {
    fn dup(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.clone()))
    }
    fn finish(&self) {
        // SAFETY: valid handle owned by the Arc; Flush waits until the client has read
        // our output, Disconnect then fails every pending operation of other threads.
        unsafe {
            FlushFileBuffers(self.h());
            DisconnectNamedPipe(self.h());
        }
    }
}

pub struct Req {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// The query as sent, for repeated parameters.
    pub pairs: Vec<(String, String)>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// Image archives and build contexts go to a file instead of `body`.
    pub spool: Option<Spool>,
    /// Bytes the client sent after this request (first stdin bytes of a hijack).
    pub pre: Vec<u8>,
}

/// A temporary file with a request body, deleted on drop.
pub struct Spool(std::path::PathBuf);

impl Spool {
    fn create() -> io::Result<(Spool, std::fs::File)> {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("winlinux-dockerd-{}-{n}.body", std::process::id());
        let p = std::env::temp_dir().join(name);
        let f = std::fs::File::create(&p)?;
        Ok((Spool(p), f))
    }
    pub fn open(&self) -> io::Result<std::fs::File> {
        std::fs::File::open(&self.0)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Req {
    pub fn empty() -> Req {
        Req {
            method: String::new(),
            path: String::new(),
            query: HashMap::new(),
            pairs: Vec::new(),
            spool: None,
            headers: HashMap::new(),
            body: Vec::new(),
            pre: Vec::new(),
        }
    }
    pub fn header(&self, k: &str) -> &str {
        self.headers.get(k).map_or("", |s| s.as_str())
    }
    /// Every value of a query parameter that may be repeated.
    pub fn all(&self, k: &str) -> Vec<&str> {
        let of_k = self.pairs.iter().filter(|(n, _)| n == k);
        of_k.map(|(_, v)| v.as_str()).collect()
    }
    pub fn flag(&self, k: &str) -> bool {
        matches!(self.query.get(k).map(|s| s.as_str()), Some("1" | "true"))
    }
    /// The `filters` query parameter: `{"k":["v"]}` or the legacy `{"k":{"v":true}}`.
    pub fn filters(&self) -> HashMap<String, Vec<String>> {
        let v: Value = self
            .query
            .get("filters")
            .and_then(|f| serde_json::from_str(f).ok())
            .unwrap_or(Value::Null);
        let mut out = HashMap::new();
        for (k, x) in v.as_object().into_iter().flatten() {
            let vals = match x {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect(),
                Value::Object(o) => o
                    .iter()
                    .filter(|(_, b)| **b == true)
                    .map(|(s, _)| s.clone())
                    .collect(),
                _ => Vec::new(),
            };
            out.insert(k.clone(), vals);
        }
        out
    }
}

pub fn pct_decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len()
                && b[i + 1].is_ascii_hexdigit()
                && b[i + 2].is_ascii_hexdigit() =>
            {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
                continue;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn fill(conn: &mut dyn Duplex, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut tmp = [0u8; 8192];
    let n = conn.read(&mut tmp)?;
    buf.extend_from_slice(&tmp[..n]);
    Ok(n)
}

fn find(buf: &[u8], pat: &[u8]) -> Option<usize> {
    buf.windows(pat.len()).position(|w| w == pat)
}

/// Reads one request; `buf` carries bytes read past the previous one. None = clean EOF.
pub fn read_req(conn: &mut dyn Duplex, buf: &mut Vec<u8>) -> io::Result<Option<Req>> {
    let end = loop {
        if let Some(i) = find(buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 1 << 16 {
            return Err(bad("request header too large"));
        }
        if fill(conn, buf)? == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(bad("truncated request"))
            };
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    buf.drain(..end + 4);
    let mut lines = head.split("\r\n");
    let mut rl = lines.next().unwrap_or("").split(' ');
    let (method, target) = (rl.next().unwrap_or(""), rl.next().unwrap_or(""));
    if method.is_empty() || !target.starts_with('/') {
        return Err(bad("bad request line"));
    }
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let pairs: Vec<(String, String)> = qs
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k, true), pct_decode(v, true))
        })
        .collect();
    let query = pairs.iter().cloned().collect();
    let mut body = Vec::new();
    let mut spool = None;
    let big = ["/images/load", "/images/create", "/build"];
    if method == "POST" && big.iter().any(|p| path.ends_with(p))
        || method == "PUT" && path.ends_with("/archive")
    {
        spool = Some(Spool::create()?);
    }
    let mut take = |b: &[u8]| match &mut spool {
        Some((_, f)) => f.write_all(b),
        None => {
            body.extend_from_slice(b);
            Ok(())
        }
    };
    // curl waits a second for this before it sends a large body, others for good
    if buf.is_empty()
        && (headers.get("expect")).is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        loop {
            let i = loop {
                if let Some(i) = find(buf, b"\r\n") {
                    break i;
                }
                if fill(conn, buf)? == 0 {
                    return Err(bad("truncated chunked body"));
                }
            };
            let n = usize::from_str_radix(
                String::from_utf8_lossy(&buf[..i])
                    .split(';')
                    .next()
                    .unwrap()
                    .trim(),
                16,
            )
            .map_err(|_| bad("bad chunk size"))?;
            buf.drain(..i + 2);
            while buf.len() < n + 2 {
                if fill(conn, buf)? == 0 {
                    return Err(bad("truncated chunked body"));
                }
            }
            take(&buf[..n])?;
            buf.drain(..n + 2);
            if n == 0 {
                break;
            }
        }
    } else if let Some(n) = headers.get("content-length") {
        let mut n: usize = n.parse().map_err(|_| bad("bad content-length"))?;
        while n > 0 {
            if buf.is_empty() && fill(conn, buf)? == 0 {
                return Err(bad("truncated body"));
            }
            let k = n.min(buf.len());
            take(&buf[..k])?;
            buf.drain(..k);
            n -= k;
        }
    }
    Ok(Some(Req {
        method: method.to_string(),
        path: pct_decode(path, false),
        query,
        pairs,
        headers,
        body,
        spool: spool.map(|(s, _)| s),
        pre: Vec::new(),
    }))
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        201 => "Created",
        101 => "UPGRADED",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Status",
    }
}

fn head(status: u16, ctype: &str, extra: &str) -> String {
    format!(
        "HTTP/1.1 {status} {}\r\nApi-Version: 1.45\r\nBuilder-Version: 2\r\nDocker-Experimental: false\r\nOstype: linux\r\nServer: winlinux\r\nContent-Type: {ctype}\r\n{extra}\r\n",
        reason(status)
    )
}

/// Complete response with Content-Length (no body bytes for HEAD).
pub fn respond(
    c: &mut dyn Write,
    status: u16,
    ctype: &str,
    body: &[u8],
    is_head: bool,
    keep: bool,
) -> io::Result<()> {
    let conn = if keep { "" } else { "Connection: close\r\n" };
    let mut out = head(
        status,
        ctype,
        &format!("Content-Length: {}\r\n{conn}", body.len()),
    )
    .into_bytes();
    if !is_head && status != 204 && status != 304 {
        out.extend_from_slice(body);
    }
    c.write_all(&out)
}

/// `respond` with extra header lines (each ending in CRLF).
pub fn respond_with(
    c: &mut dyn Write,
    status: u16,
    ctype: &str,
    extra: &str,
    body: &[u8],
    is_head: bool,
) -> io::Result<()> {
    let mut out = head(
        status,
        ctype,
        &format!("{extra}Content-Length: {}\r\n", body.len()),
    )
    .into_bytes();
    if !is_head {
        out.extend_from_slice(body);
    }
    c.write_all(&out)
}

pub fn respond_json(
    c: &mut dyn Write,
    status: u16,
    v: &Value,
    is_head: bool,
    keep: bool,
) -> io::Result<()> {
    respond(
        c,
        status,
        "application/json",
        v.to_string().as_bytes(),
        is_head,
        keep,
    )
}

/// Headers of a response whose body is streamed and ends when the connection closes.
pub fn stream_head(c: &mut dyn Write, status: u16, ctype: &str) -> io::Result<()> {
    stream_head_with(c, status, ctype, "")
}

pub fn stream_head_with(
    c: &mut dyn Write,
    status: u16,
    ctype: &str,
    extra: &str,
) -> io::Result<()> {
    let extra = format!("{extra}Connection: close\r\n");
    c.write_all(head(status, ctype, &extra).as_bytes())
}

/// The exact reply docker sends before it switches a connection to a raw stream.
pub const UPGRADE: &str = "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n";

/// RFC 3339 UTC with nanoseconds (docker's format), via days-from-civil.
pub fn rfc3339(t: SystemTime) -> String {
    since_1970(t.duration_since(UNIX_EPOCH).unwrap_or_default())
}

/// The same for a time that `SystemTime` cannot hold: on Windows it counts by 100 ns.
pub fn since_1970(d: Duration) -> String {
    let (days, rem) = ((d.as_secs() / 86400) as i64, d.as_secs() % 86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_nanos()
    )
}

pub fn now() -> String {
    rfc3339(SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_and_pct() {
        assert_eq!(
            rfc3339(UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 500)),
            "2023-11-14T22:13:20.000000500Z"
        );
        assert_eq!(pct_decode("a%2Fb+c%zz", true), "a/b c%zz");
        assert_eq!(pct_decode("a+b", false), "a+b");
    }
    #[test]
    fn a_client_that_asks_before_it_sends() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut s = l.accept().unwrap().0;
        let server = std::thread::spawn(move || {
            let mut buf = Vec::new();
            [(); 2].map(|()| read_req(&mut s, &mut buf).unwrap().unwrap().body)
        });
        let head = "POST /x HTTP/1.1\r\nContent-Length: 2\r\n";
        write!(c, "{head}Expect: 100-continue\r\n\r\n").unwrap();
        let mut got = [0; 25];
        c.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"HTTP/1.1 100 Continue\r\n\r\n");
        // who did not ask, or has sent the body along, gets no such answer
        write!(c, "ab{head}\r\ncd").unwrap();
        assert_eq!(server.join().unwrap(), [b"ab", b"cd"]);
        assert_eq!(c.read(&mut got).unwrap(), 0);
    }
}
