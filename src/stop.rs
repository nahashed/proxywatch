use crate::{cli_text::text, storage::Paths, user_service::UserService};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use nix::{
    libc::{O_NOFOLLOW, O_NONBLOCK},
    sys::stat::Mode,
    unistd::mkfifo,
};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ENDPOINT: &str = "daemon.stop";

/// A FIFO works inside the Termux app sandbox, without a service manager or access to /proc.
pub struct Endpoint {
    path: PathBuf,
    writer: File,
    worker: Option<JoinHandle<()>>,
}

impl Endpoint {
    /// Called only by the holder of daemon.lock. A fresh inode isolates each run.
    pub fn listen(paths: &Paths, shutdown: impl FnOnce() + Send + 'static) -> Result<Self> {
        let path = paths.directory().join(ENDPOINT);
        if fs::symlink_metadata(&path).is_ok_and(|entry| entry.file_type().is_fifo()) {
            fs::remove_file(&path)?;
        }
        mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR)?;
        let mut reader = File::options()
            .read(true)
            .write(true)
            .custom_flags(O_NOFOLLOW)
            .open(&path)?;
        // Keep a reader open through cleanup so concurrent stop requests can join the same run.
        let writer = File::options()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK | O_NOFOLLOW)
            .open(&path)?;
        let worker = thread::Builder::new()
            .name("proxywatch-stop".into())
            .spawn(move || {
                if reader.read_exact(&mut [0]).is_ok() {
                    shutdown();
                }
            })?;
        Ok(Self {
            path,
            writer,
            worker: Some(worker),
        })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        // Release the reader when shutdown was initiated by a terminal signal.
        let _ = self.writer.write(&[1]);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn open_writer(path: &Path) -> io::Result<File> {
    let file = File::options()
        .write(true)
        .custom_flags(O_NONBLOCK | O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.file_type().is_fifo() {
        return Err(io::Error::from(ErrorKind::InvalidData));
    }
    Ok(file)
}

fn idle(lock: &File) -> io::Result<bool> {
    match FileExt::try_lock_shared(lock) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn running(paths: &Paths) -> io::Result<bool> {
    match File::open(paths.directory().join("daemon.lock")) {
        Ok(lock) => Ok(!idle(&lock)?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Report the listeners bound by the current monitor even where /proc is restricted.
/// A stale lock file or a FIFO left behind after a crash cannot answer this check.
pub fn bound_ports(paths: &Paths) -> Option<(IpAddr, [Option<u16>; 2])> {
    let lock = File::open(paths.directory().join("daemon.lock")).ok()?;
    if idle(&lock).ok()? {
        return None;
    }
    let _live = open_writer(&paths.directory().join(ENDPOINT)).ok()?;
    let mut bytes = Vec::new();
    lock.take(128).read_to_end(&mut bytes).ok()?;
    // Releases through 0.2.0 only wrote the port pair and always used IPv4 loopback.
    serde_json::from_slice(&bytes)
        .or_else(|_| {
            serde_json::from_slice(&bytes).map(|ports| (Ipv4Addr::LOCALHOST.into(), ports))
        })
        .ok()
}

pub fn request(paths: &Paths, explicit_directory: bool) -> Result<&'static str> {
    let labels = text();
    if let Some(service) = UserService::installed(paths.directory(), explicit_directory)
        && !service.stopped()
    {
        ensure!(service.stop() && service.stopped(), labels.stop_failed);
        return Ok(labels.stopped);
    }
    let lock = match File::open(paths.directory().join("daemon.lock")) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(labels.not_running);
        }
        file => file.context(labels.stop_failed)?,
    };
    let path = paths.directory().join(ENDPOINT);
    let started = Instant::now();
    let mut pipe = loop {
        if idle(&lock)? {
            return Ok(labels.not_running);
        }
        match open_writer(&path) {
            Ok(file) => break file,
            Err(error)
                if error.kind() == ErrorKind::NotFound
                    || error.raw_os_error() == Some(nix::libc::ENXIO) =>
            {
                // A just-started monitor takes the daemon lock before opening its FIFO.
                ensure!(
                    started.elapsed() < Duration::from_secs(1),
                    labels.stop_unavailable
                );
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error).context(labels.stop_failed),
        }
    };
    let inode = pipe.metadata()?.ino();
    match pipe.write_all(&[1]) {
        Ok(()) => {}
        // A full FIFO already contains a stop request. A closed reader is shutting down.
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::BrokenPipe) => {}
        Err(error) => return Err(error).context(labels.stop_failed),
    }
    loop {
        if idle(&lock)? {
            break;
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.ino() != inode => break,
            Err(error) if error.kind() == ErrorKind::NotFound => break,
            Err(error) => return Err(error).context(labels.stop_failed),
            _ => {}
        }
        if started.elapsed() >= Duration::from_secs(30) {
            bail!(labels.stop_pending);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(labels.stopped)
}
