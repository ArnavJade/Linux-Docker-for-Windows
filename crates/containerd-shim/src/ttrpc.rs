//! TTRPC, containerd's protocol for shims: frames of a 10-byte header (length, stream, type,
//! flags) and a protobuf message. Unary calls only, which is all the task service has.
use crate::pb::{Enc, Msg};
use crate::{Handler, Res, Status, call, pipe};
use std::io::{self, Read, Write};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;

const REQUEST: u8 = 1;
const RESPONSE: u8 = 2;
const MAX: usize = 4 << 20;

fn frame(stream: u32, ty: u8, body: &[u8]) -> Vec<u8> {
    let mut f = (body.len() as u32).to_be_bytes().to_vec();
    f.extend(stream.to_be_bytes());
    f.extend([ty, 0]);
    f.extend(body);
    f
}

/// (length, stream, type) of a frame header.
fn header(h: &[u8; 10]) -> io::Result<(usize, u32, u8)> {
    let n = |i| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    match n(0) as usize {
        len if len <= MAX => Ok((len, n(4), h[8])),
        len => Err(io::Error::other(format!("ttrpc: message of {len} bytes"))),
    }
}

/// Serves one connection until the client closes it. Calls run side by side.
pub async fn serve(conn: NamedPipeServer, h: Arc<Handler>) -> io::Result<()> {
    let (mut r, mut w) = tokio::io::split(conn);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if w.write_all(&f).await.is_err() {
                return;
            }
        }
    });
    loop {
        let mut head = [0; 10];
        r.read_exact(&mut head).await?;
        let (len, stream, ty) = header(&head)?;
        let mut body = vec![0; len];
        r.read_exact(&mut body).await?;
        if ty != REQUEST {
            continue;
        }
        let (h, tx) = (h.clone(), tx.clone());
        tokio::spawn(async move {
            let r = match Msg::parse(&body) {
                Ok(m) => {
                    let path = format!("/{}/{}", m.str(1), m.str(2));
                    call(h, path, m.bytes(3).to_vec()).await
                }
                Err(e) => Err(e),
            };
            let r = match r {
                Ok(m) => Enc::new().bytes(2, &m),
                Err(Status(code, msg)) => {
                    Enc::new().msg(1, Enc::new().num(1, code.into()).str(2, &msg))
                }
            };
            let _ = tx.send(frame(stream, RESPONSE, &r.0));
        });
    }
}

/// One call on a new connection to the server at `name`.
pub fn request(name: &str, service: &str, method: &str, body: &[u8]) -> Res<Vec<u8>> {
    let mut c = pipe::open(name, true, true)?;
    let m = Enc::new().str(1, service).str(2, method).bytes(3, body);
    c.write_all(&frame(1, REQUEST, &m.0))?;
    let mut head = [0; 10];
    c.read_exact(&mut head)?;
    let mut body = vec![0; header(&head)?.0];
    c.read_exact(&mut body)?;
    let m = Msg::parse(&body)?;
    let status = m.msg(1)?;
    match status.num(1) {
        0 => Ok(m.bytes(2).to_vec()),
        code => Err(Status(code as u32, status.str(2))),
    }
}
