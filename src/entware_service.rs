// Entware uses daemontools-encore. Let the init script control supervise,
// which would otherwise restart the monitor after a FIFO stop.
use crate::storage::{ENTWARE_DATA, Paths, Settings};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use std::{
    env, fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(all(target_os = "linux", target_arch = "mips", target_endian = "little"))]
#[path = "foreground.rs"]
mod foreground;
#[cfg(all(target_os = "linux", target_arch = "mips", target_endian = "little"))]
pub use foreground::foreground_command;

const INIT: &str = "/opt/etc/init.d/S95proxywatch";
const RUN: &str = "/opt/var/service/proxywatch/run";
const PROGRAM: &str = "/opt/bin/proxywatch";
pub(crate) const STATUS_COMMAND: &str = "/opt/etc/init.d/S95proxywatch status";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    System,
}

pub enum Applied {
    Started,
    Restarted,
    Inactive,
    Failed,
}

pub struct UserService<'a> {
    directory: &'a Path,
}

// Bound short replies even for a standalone binary without coreutils-timeout.
// A background process inheriting the write end must not hold the caller open.
pub(crate) fn bounded_output(mut command: Command, seconds: u64) -> Option<(ExitStatus, Vec<u8>)> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.stdout.take()?;
                fcntl(&output, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).ok()?;
                let mut bytes = Vec::new();
                output.take(4096).read_to_end(&mut bytes).ok()?;
                return Some((status, bytes));
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn trusted_file(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o100 != 0
    })
}

fn installed_files() -> bool {
    [PROGRAM, INIT, RUN].into_iter().all(trusted_file)
        && env::current_exe()
            .ok()
            .is_some_and(|p| fs::canonicalize(PROGRAM).as_ref().ok() == Some(&p))
}

fn control(action: &str, seconds: u64) -> Option<(ExitStatus, Vec<u8>)> {
    if !installed_files() {
        return None;
    }
    let mut command = Command::new(INIT);
    command.env_clear().arg(action);
    for key in ["GOMEMLIMIT", "GOMAXPROCS"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    bounded_output(command, seconds)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Running(u32),
    Stopped,
    Unknown,
}

fn state(code: Option<i32>, output: &[u8], owner: impl FnOnce() -> Option<u32>) -> State {
    match code {
        Some(1) if output.is_empty() => State::Stopped,
        Some(0) => {
            let pid = std::str::from_utf8(output)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            match pid {
                Some(pid) if pid > 1 && owner() == Some(pid) => State::Running(pid),
                _ => State::Unknown,
            }
        }
        _ => State::Unknown,
    }
}

impl UserService<'static> {
    pub fn installed(directory: &Path, _explicit_directory: bool) -> Option<Self> {
        // The service itself passes an explicit --directory. Only its exact
        // installation is eligible. Other profiles retain the ordinary FIFO.
        let root = Path::new(ENTWARE_DATA);
        (directory == root && installed_files()).then_some(Self { directory: root })
    }
}

impl UserService<'_> {
    pub(crate) fn scope(&self) -> Scope {
        Scope::System
    }

    fn state(&self) -> State {
        let Some((status, output)) = control("pid", 4) else {
            return State::Unknown;
        };
        state(status.code(), &output, || {
            let paths = Paths::resolve(Some(self.directory.to_owned())).ok()?;
            // The init script verifies the executable and arguments of the supervised PID.
            #[cfg(target_os = "linux")]
            {
                crate::handover::flock_pid(&paths)
            }
            #[cfg(not(target_os = "linux"))]
            crate::handover::lock_owner_pid(&paths)
        })
    }

    pub(crate) fn stopped(&self) -> bool {
        self.state() == State::Stopped
    }
    pub(crate) fn inactive_disabled(&self) -> bool {
        self.stopped()
    }
    pub(crate) fn available_for_handover(&self) -> bool {
        false
    }
    pub(crate) fn prepare_handover(&self) -> bool {
        false
    }
    pub(crate) fn waiting_for_activation(&self) -> bool {
        false
    }
    pub(crate) fn activation_matches(&self, _settings: &Settings) -> bool {
        true
    }
    pub(crate) fn activated_ports(&self, _settings: &Settings) -> Vec<u16> {
        Vec::new()
    }

    pub(crate) fn pid(&self) -> Option<u32> {
        match self.state() {
            State::Running(pid) => Some(pid),
            _ => None,
        }
    }
    pub(crate) fn active(&self) -> bool {
        self.pid().is_some()
    }

    pub(crate) fn start(&self) -> bool {
        self.stopped()
            && Paths::resolve(Some(self.directory.to_owned()))
                .is_ok_and(|p| matches!(crate::stop::running(&p), Ok(false)))
            && control("start", 20).is_some_and(|(status, _)| status.success())
    }

    pub(crate) fn stop(&self) -> bool {
        self.active()
            && control("stop", 40).is_some_and(|(status, _)| status.success())
            && self.stopped()
    }

    pub(crate) fn restart(&self, expected_pid: u32) -> Applied {
        if self.pid() == Some(expected_pid)
            && control("restart", 60).is_some_and(|(status, _)| status.success())
        {
            Applied::Restarted
        } else {
            Applied::Failed
        }
    }
    pub fn apply(&self, first_setup: bool) -> Applied {
        if !first_setup && self.stopped() {
            Applied::Inactive
        } else if first_setup && self.start() {
            Applied::Started
        } else {
            Applied::Failed
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/entware_service.rs"]
mod tests;
