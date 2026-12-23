//! What containerd needs to run Linux containers through winlinux.exe: the runtime shim
//! `containerd-shim-winlinux-v1.exe` (shim, task, spec) and `winlinux-snapshotter.exe`
//! (snapshots), with the protocols they speak (pb, ttrpc, grpc, pipe). docs/S5-containerd.md.
pub mod grpc;
pub mod pb;
pub mod pipe;
pub mod shim;
pub mod snapshots;
pub mod spec;
pub mod task;
pub mod ttrpc;
mod win;

use std::sync::{Mutex, MutexGuard};

/// A gRPC status that is not OK; TTRPC uses the same codes.
#[derive(Debug, Clone, PartialEq)]
pub struct Status(pub u32, pub String);

pub const INVALID_ARGUMENT: u32 = 3;
pub const NOT_FOUND: u32 = 5;
pub const ALREADY_EXISTS: u32 = 6;
pub const FAILED_PRECONDITION: u32 = 9;
pub const UNIMPLEMENTED: u32 = 12;
pub const INTERNAL: u32 = 13;

pub type Res<T> = Result<T, Status>;

/// Answers a call: "/service/Method" and the request message give the response message.
pub type Handler = dyn Fn(&str, &[u8]) -> Res<Vec<u8>> + Send + Sync;

pub fn fail<T>(code: u32, msg: impl Into<String>) -> Res<T> {
    Err(Status(code, msg.into()))
}

impl From<std::io::Error> for Status {
    fn from(e: std::io::Error) -> Status {
        Status(INTERNAL, e.to_string())
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs a handler off the connection's thread; a panic becomes an error of this call.
pub(crate) async fn call(h: std::sync::Arc<Handler>, path: String, body: Vec<u8>) -> Res<Vec<u8>> {
    let r = tokio::task::spawn_blocking(move || h(&path, &body)).await;
    r.unwrap_or_else(|e| fail(INTERNAL, e.to_string()))
}
