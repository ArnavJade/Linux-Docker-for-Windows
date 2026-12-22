//! Named pipe servers. The default ACL lets in the user, administrators and SYSTEM, and not the
//! token of a container (test `supervise::tests::confined`).
use std::io;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

/// Creates the pipe; an error if somebody serves that name already.
pub fn bind(name: &str) -> io::Result<NamedPipeServer> {
    ServerOptions::new().first_pipe_instance(true).create(name)
}

/// Hands every client of the pipe made by `bind` to `serve`.
pub async fn accept(
    mut free: NamedPipeServer,
    name: &str,
    mut serve: impl FnMut(NamedPipeServer),
) -> io::Result<()> {
    loop {
        let r = free.connect().await;
        let client = std::mem::replace(&mut free, ServerOptions::new().create(name)?);
        if r.is_ok() {
            serve(client); // an error: it was gone before we looked
        }
    }
}

/// Opens a pipe as its client; waits a moment when all instances are taken.
pub fn open(name: &str, read: bool, write: bool) -> io::Result<std::fs::File> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    loop {
        match std::fs::File::options().read(read).write(write).open(name) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 100 => tries += 1,
            r => return r,
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
