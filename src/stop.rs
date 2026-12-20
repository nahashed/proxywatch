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
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ENDPOINT: &str = "daemon.stop";

static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn request_reload(_: nix::libc::c_int) {
    RELOAD.store(true, Ordering::Relaxed);
}

// Install after ctrlc, which otherwise treats SIGHUP as a shutdown request.
pub fn install_reload_handler() -> Result<()> {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    let action = SigAction::new(
        SigHandler::Handler(request_reload),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    // SAFETY: The handler only stores a lock-free atomic flag. The monitor
    // performs all I/O and validation outside the signal handler.
    unsafe { sigaction(Signal::SIGHUP, &action) }?;
    Ok(())
}

pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::Relaxed)
}

/// A FIFO works inside the Termux app sandbox, without a service manager or access to /proc.
pub struct Endpoint {
    path: PathBuf,
    writer: File,
    worker: Option<JoinHandle<()>>,
}

impl Endpoint {
    /// Called only by the holder of daemon.lock. A fresh inode isolates each run.
    pub fn listen(paths: &Paths, shutdown: impl FnOnce() + Send + 'static) -> Result<Self> {
        let path = paths.runtime_directory(true)?.join(ENDPOINT);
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

/// A snapshot can outlive the monitor that wrote it, including during socket activation.
pub fn snapshot_status(status: &str, running: bool) -> &str {
    match status {
        "starting" | "healthy" | "degraded" | "outage" if running => status,
        "starting" | "healthy" | "degraded" | "outage" | "stopped" => "stopped",
        _ => "unknown",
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
pub fn bound_ports(paths: &Paths) -> Option<(IpAddr, [Option<u16>; 3])> {
    bound_listeners(paths).map(|(address, ports, _)| (address, ports))
}

type BoundListeners = (IpAddr, [Option<u16>; 3], Vec<u16>);

pub fn bound_listeners(paths: &Paths) -> Option<BoundListeners> {
    let lock = File::open(paths.directory().join("daemon.lock")).ok()?;
    if idle(&lock).ok()? {
        return None;
    }
    let _live = open_writer(&paths.runtime_directory(false).ok()?.join(ENDPOINT)).ok()?;
    let mut bytes = Vec::new();
    lock.take(512).read_to_end(&mut bytes).ok()?;
    // Versions 0.3 and 0.4 included the address but had no mixed port.
    // Earlier daemons wrote just the two ports and listened on IPv4 loopback.
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Bound {
        Services(BoundListeners),
        Current(IpAddr, [Option<u16>; 3]),
        Previous(IpAddr, [Option<u16>; 2]),
        Legacy([Option<u16>; 2]),
    }
    Some(match serde_json::from_slice(&bytes).ok()? {
        Bound::Services(listeners) => listeners,
        Bound::Current(address, ports) => (address, ports, vec![]),
        Bound::Previous(address, [http, socks]) => (address, [http, socks, None], vec![]),
        Bound::Legacy([http, socks]) => (Ipv4Addr::LOCALHOST.into(), [http, socks, None], vec![]),
    })
}

pub fn request(paths: &Paths, explicit_directory: bool) -> Result<&'static str> {
    let labels = text();
    if let Some(service) = UserService::installed(paths.directory(), explicit_directory)
        && (!service.stopped() || service.waiting_for_activation())
    {
        ensure!(
            service.stop() && service.stopped() && !service.waiting_for_activation(),
            labels.stop_failed
        );
        return Ok(labels.stopped);
    }
    let lock = match File::open(paths.directory().join("daemon.lock")) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(labels.not_running);
        }
        file => file.context(labels.stop_failed)?,
    };
    let path = paths.runtime_directory(false)?.join(ENDPOINT);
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_live_mixed_listeners_and_both_legacy_lock_formats() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().to_owned()))?;
        let lock = paths.lock()?;
        let _endpoint = Endpoint::listen(&paths, || {})?;
        for (wire, ip, ports) in [
            (r#"[8080,null]"#, "127.0.0.1", [Some(8080), None, None]),
            (r#"["::1",[null,1080]]"#, "::1", [None, Some(1080), None]),
            (
                r#"["::1",[null,null,8181]]"#,
                "::1",
                [None, None, Some(8181)],
            ),
            (
                r#"["127.0.0.1",[8080,1080,8181]]"#,
                "127.0.0.1",
                [Some(8080), Some(1080), Some(8181)],
            ),
        ] {
            fs::write(paths.directory().join("daemon.lock"), wire)?;
            assert_eq!(bound_ports(&paths), Some((ip.parse()?, ports)));
        }
        let services = vec![65535; 32];
        let ports = [Some(8080), None, None];
        fs::write(
            paths.directory().join("daemon.lock"),
            serde_json::to_vec(&("::1", ports, &services))?,
        )?;
        assert_eq!(
            bound_listeners(&paths),
            Some(("::1".parse()?, ports, services))
        );
        assert_eq!(bound_ports(&paths), Some(("::1".parse()?, ports)));
        FileExt::unlock(&lock)?;
        assert!(bound_ports(&paths).is_none());
        Ok(())
    }
}
