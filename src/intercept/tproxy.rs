//! Check the registered targets, not just the module file or loader exit code.
use std::{
    fs, io,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn registered(targets: &str) -> bool {
    targets.lines().any(|name| name.trim() == "TPROXY")
}

pub(super) fn available() -> bool {
    let has = |path: &str| fs::read_to_string(path).is_ok_and(|list| registered(&list));
    has("/proc/net/ip_tables_targets") && (!super::ipv6() || has("/proc/net/ip6_tables_targets"))
        || super::firewall::nft_tproxy()
}

fn load(tool: &str, argument: &Path) -> io::Result<()> {
    let mut child = Command::new(tool)
        .arg(argument)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    Ok(())
}

pub(super) fn load_module(name: &str) {
    // Respect modprobe policy and dependencies. Only bare systems without
    // modprobe should try the firmware's module for the running kernel.
    if load("modprobe", Path::new(name)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        && let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease")
        && let release = release.trim()
        && !matches!(release, "" | "." | "..")
        && !release.contains('/')
    {
        let path = Path::new("/lib/modules")
            .join(release)
            .join(format!("{name}.ko"));
        let _ = load("insmod", &path);
    }
}

#[derive(Default)]
pub(super) struct Loader {
    attempted: Option<Instant>,
}

impl Loader {
    pub(super) fn ready(&mut self) -> bool {
        if available() {
            return true;
        }
        if self
            .attempted
            .is_some_and(|at| at.elapsed() < Duration::from_secs(30))
        {
            return false;
        }
        self.attempted = Some(Instant::now());
        load_module("xt_TPROXY");
        available()
    }
}
