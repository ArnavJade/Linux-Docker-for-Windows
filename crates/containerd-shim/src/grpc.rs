//! gRPC server: a call is an HTTP/2 stream with one request message and one response message.
//! `Snapshots.List` streams its answer; one message with all snapshots is a valid stream.
use crate::{Handler, Status, UNIMPLEMENTED, call, fail};
use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Request, Response};
use std::sync::Arc;
use tokio::net::windows::named_pipe::NamedPipeServer;

/// Serves one connection until the client closes it. Calls run side by side.
pub async fn serve(conn: NamedPipeServer, h: Arc<Handler>) -> Result<(), h2::Error> {
    let mut conn = h2::server::handshake(conn).await?;
    while let Some(r) = conn.accept().await {
        let (req, respond) = r?;
        tokio::spawn(answer(req, respond, h.clone()));
    }
    Ok(())
}

async fn answer(
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    h: Arc<Handler>,
) -> Result<(), h2::Error> {
    let path = req.uri().path().to_string();
    let mut body = req.into_body();
    let mut buf = Vec::new();
    while let Some(d) = body.data().await {
        let d = d?;
        body.flow_control().release_capacity(d.len())?;
        buf.extend_from_slice(&d);
    }
    let r = match unframe(&buf) {
        Some(m) => call(h, path, m.to_vec()).await,
        None => fail(UNIMPLEMENTED, "not one uncompressed message"),
    };
    let mut head = Response::new(());
    let grpc = HeaderValue::from_static("application/grpc");
    head.headers_mut().insert("content-type", grpc);
    let mut out = respond.send_response(head, false)?;
    let (code, msg) = match r {
        Ok(m) => {
            out.send_data(frame(&m).into(), false)?;
            (0, String::new())
        }
        Err(Status(code, msg)) => (code, msg),
    };
    let mut t = HeaderMap::new();
    t.insert("grpc-status", code.into());
    if let Ok(v) = HeaderValue::from_str(&percent(&msg)) {
        t.insert("grpc-message", v);
    }
    out.send_trailers(t)
}

pub fn frame(m: &[u8]) -> Vec<u8> {
    [&[0], &(m.len() as u32).to_be_bytes()[..], m].concat()
}

/// The message in the body of a call, if it is exactly one and not compressed.
pub fn unframe(b: &[u8]) -> Option<&[u8]> {
    let (head, m) = b.split_at_checked(5)?;
    (head[0] == 0 && head[1..] == (m.len() as u32).to_be_bytes()).then_some(m)
}

/// `grpc-message` is percent-encoded.
pub fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b' '..=b'~' if b != b'%' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing() {
        assert_eq!(frame(b"ab"), *b"\0\0\0\0\x02ab");
        assert_eq!(unframe(b"\0\0\0\0\x02ab"), Some(&b"ab"[..]));
        for bad in [
            &b"\0\0\0"[..],
            b"\x01\0\0\0\x02ab",
            b"\0\0\0\0\x03ab",
            b"\0\0\0\0\x01ab",
        ] {
            assert_eq!(unframe(bad), None);
        }
        assert_eq!(percent("50% \u{e4}\n"), "50%25 %C3%A4%0A");
    }
}
