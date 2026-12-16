//! Releases before 1.0.1 left no xray.runtime record. Restrict recovery
//! to a complete, idle Xray socket pair inside this locked installation.
use super::lifetime::socket_directory_name;
use crate::storage::Paths;
use fs2::FileExt;
use nix::{
    dir::Dir,
    fcntl::{AtFlags, OFlag, openat},
    libc,
    sys::stat::{FileStat, Mode, fstat, fstatat},
    unistd::{UnlinkatFlags, unlinkat},
};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{ffi::OsStr, fs::File, io::ErrorKind, os::unix::ffi::OsStrExt, path::Path};

const SOCKET: &str = "api.sock";
const LOCK: &str = "api.sock.lock";

fn flags() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC
}

fn entry(parent: &Dir, name: &Path) -> Option<FileStat> {
    fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW).ok()
}

fn unchanged(parent: &Dir, name: &Path, old: &FileStat) -> bool {
    entry(parent, name).is_some_and(|new| {
        new.st_dev == old.st_dev
            && new.st_ino == old.st_ino
            && new.st_uid == old.st_uid
            && new.st_mode == old.st_mode
            && new.st_nlink == old.st_nlink
            && new.st_size == old.st_size
    })
}

fn private(dir: &FileStat) -> bool {
    // SAFETY: geteuid has no preconditions.
    dir.st_mode == libc::S_IFDIR | 0o700 && dir.st_uid == unsafe { libc::geteuid() }
}

fn only_pair(dir: &mut Dir) -> bool {
    dir.iter().all(|e| {
        e.is_ok_and(|e| {
            matches!(
                e.file_name().to_bytes(),
                b"." | b".." | b"api.sock" | b"api.sock.lock"
            )
        })
    })
}

fn cleanup_one(root: &Dir, path: &Path, name: &Path) -> Option<()> {
    let mut dir = Dir::openat(root, name, flags() | OFlag::O_DIRECTORY, Mode::empty()).ok()?;
    let info = fstat(&dir).ok()?;
    if !private(&info) || info.st_dev != fstat(root).ok()?.st_dev || !only_pair(&mut dir) {
        return None;
    }
    let socket = entry(&dir, Path::new(SOCKET))?;
    let lock = entry(&dir, Path::new(LOCK))?;
    if socket.st_mode != libc::S_IFSOCK | 0o600
        || lock.st_mode & libc::S_IFMT != libc::S_IFREG
        || !matches!(lock.st_mode & 0o7777, 0o600 | 0o640 | 0o644 | 0o660 | 0o664)
        || [&socket, &lock].iter().any(|s| {
            s.st_uid != info.st_uid || s.st_dev != info.st_dev || s.st_nlink != 1 || s.st_size != 0
        })
    {
        return None;
    }

    // Xray holds this lock for the listener's lifetime. A full accept
    // queue or an ambiguous connect failure must never look like a crash.
    let guard = File::from(openat(&dir, LOCK, flags(), Mode::empty()).ok()?);
    FileExt::try_lock_exclusive(&guard).ok()?;
    let held = fstat(&guard).ok()?;
    if held.st_dev != lock.st_dev || held.st_ino != lock.st_ino {
        return None;
    }
    let probe = Socket::new(Domain::UNIX, Type::STREAM, None).ok()?;
    probe.set_nonblocking(true).ok()?;
    let addr = SockAddr::unix(path.join(name).join(SOCKET)).ok()?;
    if probe.connect(&addr).err()?.kind() != ErrorKind::ConnectionRefused {
        return None;
    }

    // Check the names again after probing. Never recurse or follow a
    // replacement directory, even if it was swapped for a symbolic link.
    if !only_pair(&mut dir)
        || !unchanged(root, name, &info)
        || !unchanged(&dir, Path::new(LOCK), &lock)
        || !unchanged(&dir, Path::new(SOCKET), &socket)
    {
        return None;
    }
    unlinkat(&dir, SOCKET, UnlinkatFlags::NoRemoveDir).ok()?;
    if !unchanged(&dir, Path::new(LOCK), &lock) {
        return None;
    }
    unlinkat(&dir, LOCK, UnlinkatFlags::NoRemoveDir).ok()?;
    // Removing the pair changes both the directory size and, on APFS, its link count.
    let empty = fstat(&dir).ok()?;
    if private(&empty) && unchanged(root, name, &empty) {
        unlinkat(root, name, UnlinkatFlags::RemoveDir).ok()?;
    }
    Some(())
}

pub(crate) fn cleanup_legacy(paths: &Paths, daemon: &File) {
    // Best effort only. Never scan a shared temporary directory.
    let path = paths.directory();
    let Ok(mut root) = Dir::open(path, flags() | OFlag::O_DIRECTORY, Mode::empty()) else {
        return;
    };
    let Ok(lock) = fstat(daemon) else { return };
    if !fstat(&root).is_ok_and(|info| private(&info) && info.st_uid == lock.st_uid)
        || lock.st_nlink != 1
        || lock.st_mode & libc::S_IFMT != libc::S_IFREG
        || !unchanged(&root, Path::new("daemon.lock"), &lock)
    {
        return;
    }
    // A legacy build used a private temporary directory instead when
    // the canonical socket path could not be passed to Xray.
    let Ok(path) = path.canonicalize() else {
        return;
    };
    if super::api::socket_path(&path.join("pwXXXXXX")).is_none() {
        return;
    }
    let names: Vec<_> = root
        .iter()
        .flatten()
        .filter_map(|e| {
            let name = Path::new(OsStr::from_bytes(e.file_name().to_bytes()));
            socket_directory_name(name).then(|| name.to_owned())
        })
        .collect();
    for name in names {
        cleanup_one(&root, &path, &name);
    }
}
