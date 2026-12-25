//! shutdown.
use crate::vfs::FileKind;
use crate::{Flow, Process, R};
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(crate) fn sys_shutdown(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let f = p.fd(a[0])?;
    let r = crate::net::call(p, nr, a)?;
    if a[1] != 1 && matches!(f.kind, FileKind::Unix(_)) {
        // SHUT_RD, SHUT_RDWR: readable (end of file) and EPOLLRDHUP from now on
        f.rd_shut.store(true, Ordering::SeqCst);
        f.edge(0);
    }
    Ok(r)
}
