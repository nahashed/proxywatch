//! Keep executable faults off removable storage while the LAN depends on us.
//! The monitor holds daemon.lock until after the last Xray child has exited.
use crate::{
    intercept,
    runtime_text::message,
    storage::{Paths, Settings},
};
use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{PosixFadviseAdvice::POSIX_FADV_DONTNEED, posix_fadvise},
    libc,
    sys::statfs::{TMPFS_MAGIC, statfs},
    unistd::{AccessFlags, access},
};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tempfile::TempPath;

pub(crate) fn prepare(paths: &Paths, settings: &mut Settings) -> Option<TempPath> {
    if !crate::ENTWARE {
        return None;
    }
    let minimum = settings.intercept.as_ref()?.min_available_mib;
    match stage(paths.directory(), Path::new(&settings.xray_binary), minimum) {
        Ok(image) => {
            // Only the in-memory settings change. Reload compares the original
            // configured path and keeps this image until the monitor restarts.
            settings.xray_binary = image.to_string_lossy().into_owned();
            Some(image)
        }
        Err(error) => {
            settings.intercept = None;
            eprintln!("{} ({error})", message!(intercept_ram));
            None
        }
    }
}

fn stage(profile: &Path, source: &Path, minimum: Option<u64>) -> Result<TempPath> {
    let dir = intercept::volatile_directory(Path::new("/tmp"), profile, true)?;
    ensure!(
        statfs(&dir)?.filesystem_type() == TMPFS_MAGIC,
        "/tmp: tmpfs required"
    );
    let target = dir.join("xray");
    ensure!(source.canonicalize()? != target, "reserved Xray path");
    remove_stale(&dir)?;
    // SAFETY: MCL_CURRENT takes no pointers. Lock just this process's mappings
    // before starting worker threads, without pinning later heap allocations.
    if unsafe { libc::mlockall(libc::MCL_CURRENT) } != 0 {
        return Err(io::Error::last_os_error()).context("mlockall");
    }
    let image = copy(source, &target, |bytes| {
        intercept::memory_ok(minimum, bytes.div_ceil(1024))
    })?;
    access(&*image, AccessFlags::X_OK)?;
    Ok(image)
}

// Called only with daemon.lock, including the supervisor's SIGKILL cleanup.
pub(crate) fn remove_stale(directory: &Path) -> io::Result<()> {
    match fs::remove_file(directory.join("xray")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn copy(source: &Path, target: &Path, space: impl Fn(u64) -> bool) -> Result<TempPath> {
    access(source, AccessFlags::X_OK)?;
    let mut reader = File::open(source)?;
    let original = reader.metadata()?;
    ensure!(
        original.is_file() && original.len() > 0,
        "invalid Xray executable"
    );
    ensure!(space(original.len()), "insufficient memory");
    let mut writer = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(target)?;
    let image = TempPath::try_from_path(target)?;
    // Drop clean source pages in batches instead of keeping two full images
    // during the copy. DONTNEED is advisory and never flushes other files.
    let mut buffer = vec![0; 64 * 1024];
    let mut offset = 0;
    let mut advised = 0;
    while offset < original.len() {
        let n = (original.len() - offset).min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..n])?;
        writer.write_all(&buffer[..n])?;
        offset += n as u64;
        if offset - advised >= 1024 * 1024 || offset == original.len() {
            let _ = posix_fadvise(
                &reader,
                advised as _,
                (offset - advised) as _,
                POSIX_FADV_DONTNEED,
            );
            advised = offset;
        }
    }
    let after = reader.metadata()?;
    ensure!(
        after.len() == original.len()
            && after.ctime() == original.ctime()
            && after.ctime_nsec() == original.ctime_nsec(),
        "Xray changed during copy"
    );
    ensure!(space(0), "insufficient memory");
    writer.set_permissions(Permissions::from_mode(0o500))?;
    Ok(image)
}

#[cfg(test)]
#[path = "../tests/unit/entware_ram.rs"]
mod tests;
