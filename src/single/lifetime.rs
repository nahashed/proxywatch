//! Recovery runs only while holding daemon.lock. Never glob pw* or trust a PID alone.
use crate::storage::Paths;
use anyhow::Result;
use nix::libc;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};
use tempfile::TempPath;

const RECORD: &str = "xray.runtime";

#[derive(Serialize, Deserialize)]
struct Owner {
    directory: PathBuf,
    root: (u64, u64),
    identity: (u64, u64),
    pid: u32,
    #[cfg(target_os = "macos")]
    started: (u64, u64),
}

fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

pub(super) fn record(paths: &Paths, directory: &Path, pid: u32) -> Result<TempPath> {
    let runtime = Paths::resolve(Some(paths.runtime_directory(true)?))?;
    let owner = Owner {
        directory: directory.to_owned(),
        root: identity(&fs::metadata(runtime.directory())?),
        identity: identity(&fs::symlink_metadata(directory)?),
        pid,
        #[cfg(target_os = "macos")]
        started: mac::started(pid, std::process::id())
            .ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?,
    };
    runtime.write(RECORD, &owner)?;
    Ok(TempPath::try_from_path(runtime.directory().join(RECORD))?)
}

fn private(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

pub(super) fn socket_directory_name(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("pw"))
        .is_some_and(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub(crate) fn recover(paths: &Paths) -> Result<()> {
    let runtime = paths.runtime_directory(false)?;
    if runtime != paths.directory() {
        recover_in(&Paths::resolve(Some(runtime))?)?;
    }
    // Older monitors kept both the socket and its ownership record on disk.
    recover_in(paths)
}

fn recover_in(paths: &Paths) -> Result<()> {
    let record = paths.directory().join(RECORD);
    if !fs::symlink_metadata(&record).is_ok_and(|m| m.is_file() && private(&m) && m.len() < 4096) {
        return Ok(());
    }
    let Some(owner) = paths.read::<Owner>(RECORD)? else {
        return Ok(());
    };
    let dir = &owner.directory;
    let root = paths.directory().canonicalize()?;
    if socket_directory_name(dir)
        && identity(&fs::metadata(&root)?) == owner.root
        && (dir.parent() == Some(&root)
            || dir.parent() == Some(&crate::storage::temporary_directory().canonicalize()?))
        && fs::symlink_metadata(dir)
            .is_ok_and(|m| m.is_dir() && private(&m) && identity(&m) == owner.identity)
    {
        let socket = dir.join("api.sock");
        let lock = dir.join("api.sock.lock");
        #[cfg(target_os = "macos")]
        mac::stop(&owner, &socket)?;
        if fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(socket);
        }
        if fs::symlink_metadata(&lock).is_ok_and(|m| m.is_file()) {
            let _ = fs::remove_file(lock);
        }
        // An unexpected file must survive recovery.
        let _ = fs::remove_dir(dir);
    }
    fs::remove_file(record)?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use std::{
        mem::MaybeUninit,
        os::{fd::AsRawFd, unix::net::UnixStream},
    };

    pub(super) fn started(pid: u32, parent: u32) -> Option<(u64, u64)> {
        let pid = i32::try_from(pid).ok().filter(|id| *id > 1)?;
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = size_of_val(&info) as i32;
        // SAFETY: the kernel writes a proc_bsdinfo, consumed only on a complete read.
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if read != size {
            return None;
        }
        // SAFETY: the kernel initialized all fields. geteuid has no preconditions.
        let (info, uid) = unsafe { (info.assume_init(), libc::geteuid()) };
        (info.pbi_ppid == parent && info.pbi_uid == uid)
            .then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
    }

    fn peer(socket: &Path) -> Option<u32> {
        let stream = UnixStream::connect(socket).ok()?;
        let mut pid: libc::pid_t = 0;
        let mut size = size_of_val(&pid) as libc::socklen_t;
        // SAFETY: LOCAL_PEERPID returns one pid_t for the connected local socket.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut pid).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(pid as u32)
    }

    pub(super) fn stop(owner: &Owner, socket: &Path) -> Result<()> {
        // The former child must have been adopted by launchd, have the same
        // birth time and still own the private Xray control socket.
        if started(owner.pid, 1) != Some(owner.started) {
            return Ok(());
        }
        for _ in 0..50 {
            if fs::symlink_metadata(socket).is_ok_and(|m| m.file_type().is_socket() && private(&m))
                && peer(socket) == Some(owner.pid)
                && started(owner.pid, 1) == Some(owner.started)
            {
                kill(Pid::from_raw(owner.pid as i32), Signal::SIGKILL)?;
                return Ok(());
            }
            if started(owner.pid, 1) != Some(owner.started) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        anyhow::bail!(crate::runtime_text::message!(xray_control))
    }
}
