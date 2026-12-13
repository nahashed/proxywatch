use super::*;
use nix::libc;
use std::{
    env,
    os::fd::{FromRawFd, RawFd},
    sync::Mutex,
};

type Listeners = [Option<TcpListener>; 3];
static ACTIVATED: Mutex<Listeners> = Mutex::new([None, None, None]);

fn option(fd: RawFd, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of_val(&value) as libc::socklen_t;
    // SAFETY: The three SOL_SOCKET options below all return an int.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

fn validate(fd: RawFd) -> Result<()> {
    ensure!(option(fd, libc::SO_TYPE)? == libc::SOCK_STREAM);
    ensure!(option(fd, libc::SO_PROTOCOL)? == libc::IPPROTO_TCP);
    ensure!(option(fd, libc::SO_ACCEPTCONN)? == 1);
    Ok(())
}

fn claim(fd: RawFd) -> Result<TcpListener> {
    // SAFETY: fcntl checks the descriptor number. Reject a missing descriptor or one
    // opened by Rust after exec (already CLOEXEC) before claiming ownership.
    ensure!(unsafe { libc::fcntl(fd, libc::F_GETFD) } == 0);
    validate(fd)?;
    // SAFETY: systemd transferred this listening socket to us at exec. This runs
    // before worker threads or children are started, once per descriptor.
    let listener = unsafe { TcpListener::from_raw_fd(fd) };
    // SAFETY: fd remains owned by listener. Do not pass a public listener to Xray.
    ensure!(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0);
    Ok(listener)
}

fn collect(
    count: usize,
    names: &str,
    mut take: impl FnMut(RawFd) -> Result<TcpListener>,
) -> Result<Listeners> {
    let mut listeners = Listeners::default();
    ensure!((1..=listeners.len()).contains(&count) && names.split(':').count() == count);
    for (i, name) in names.split(':').enumerate() {
        let slot = match name {
            "http" => 0,
            "socks" => 1,
            "mixed" => 2,
            _ => anyhow::bail!(message!(invalid_activation)),
        };
        ensure!(listeners[slot].is_none());
        listeners[slot] = Some(take(3 + i as RawFd)?);
    }
    Ok(listeners)
}

pub(super) fn prepare() -> Result<()> {
    if env::var("LISTEN_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        != Some(std::process::id())
    {
        return Ok(());
    }
    let count = env::var("LISTEN_FDS")?.parse::<usize>()?;
    if count == 0 {
        return Ok(());
    }
    let listeners = collect(count, &env::var("LISTEN_FDNAMES")?, claim)?;
    *ACTIVATED.lock().expect("activation lock poisoned") = listeners;
    Ok(())
}

pub(super) fn take() -> Listeners {
    std::mem::take(&mut *ACTIVATED.lock().expect("activation lock poisoned"))
}

#[cfg(test)]
#[path = "../../tests/unit/activation.rs"]
mod tests;
