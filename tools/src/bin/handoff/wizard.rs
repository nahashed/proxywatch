use anyhow::{Context, Result, bail};
use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    poll::{PollFd, PollFlags, poll},
    pty::{Winsize, openpty},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsFd,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use super::support::{APP, DIRECT, TARGET};

pub struct Wizard {
    child: Child,
    terminal: File,
    transcript: Vec<u8>,
    consumed: usize,
}

impl Wizard {
    pub fn new(restricted: bool) -> Result<Self> {
        let size = Winsize {
            ws_row: 50,
            ws_col: 180,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pty = openpty(Some(&size), None)?;
        for fd in [&pty.master, &pty.slave] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        }
        let mut command = Command::new("setsid");
        command.args(["--ctty", "--"]);
        if restricted {
            command.args(["/usr/bin/setpriv", "--bounding-set=-sys_ptrace"]);
        }
        let child = command
            .args([APP, "tui"])
            .env("PROXYWATCH_INSTALL_SETUP", "1")
            .env("LANG", "C.UTF-8")
            .env("TERM", "xterm-256color")
            .env("HOME", "/root")
            .stdin(pty.slave.try_clone()?)
            .stdout(pty.slave.try_clone()?)
            .stderr(pty.slave)
            .spawn()
            .context("Start setup wizard on its controlling terminal")?;
        Ok(Self {
            child,
            terminal: File::from(pty.master),
            transcript: Vec::new(),
            consumed: 0,
        })
    }

    pub fn log(&self) -> String {
        String::from_utf8_lossy(&self.transcript).into_owned()
    }

    pub fn wait_for(&mut self, label: &str, seconds: u64) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            let pending = &self.transcript[self.consumed..];
            if let Some(position) = pending
                .windows(label.len())
                .position(|w| w == label.as_bytes())
            {
                self.consumed += position + label.len();
                return Ok(());
            }
            if label == "Temporarily stop xray.service"
                && String::from_utf8_lossy(pending).contains("No subscription node passed")
            {
                bail!("The isolated subscription failed the preflight");
            }
            if Instant::now() >= deadline {
                break;
            }
            let mut fds = [PollFd::new(self.terminal.as_fd(), PollFlags::POLLIN)];
            if poll(&mut fds, 200u16)? == 0 {
                continue;
            }
            let mut buf = [0; 8192];
            match self.terminal.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => self.transcript.extend_from_slice(&buf[..n]),
                // Linux PTYs return EIO once the last slave descriptor closes.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => return Err(e.into()),
            }
        }
        let tail = &self.transcript[self.transcript.len().saturating_sub(1800)..];
        bail!(
            "Wizard did not reach {label:?}. Terminal output:\n{}",
            String::from_utf8_lossy(tail)
        )
    }

    pub fn wait(&mut self, label: &str) -> Result<()> {
        self.wait_for(label, 35)
    }

    pub fn send(&mut self, keys: &str) -> Result<()> {
        // Dialoguer switches terminal modes between prompts.
        thread::sleep(Duration::from_millis(80));
        if keys.starts_with("http://") || keys.starts_with("https://") {
            self.terminal.write_all(keys.as_bytes())?;
        } else {
            for byte in keys.bytes() {
                self.terminal.write_all(&[byte])?;
                thread::sleep(Duration::from_millis(25));
            }
        }
        Ok(())
    }

    pub fn choose(&mut self, label: &str, keys: &str) -> Result<()> {
        self.wait(label)?;
        self.send(keys)
    }

    // Live API actions vary with the monitor and configuration. Count the
    // visible rows after the initial selection, not a fixed number of keys.
    pub fn choose_main(&mut self, label: &str) -> Result<()> {
        self.wait("Now · Refresh status")?;
        let start = self.consumed;
        self.wait("Close menu")?;
        let rows = String::from_utf8_lossy(&self.transcript[start..self.consumed]);
        let offset = rows
            .lines()
            .position(|line| line.contains(label))
            .with_context(|| format!("Missing menu action {label:?}"))?;
        self.send(&format!("{}\r", "j".repeat(offset)))
    }

    pub fn open_saved_conflict(&mut self) -> Result<()> {
        self.choose_main("Resolve port conflict")?;
        self.wait("Local ports are in use")
    }

    pub fn saved_handover(&mut self) -> Result<()> {
        self.open_saved_conflict()?;
        self.choose("Test the subscription for handover", "jjj\r")
    }

    pub fn first_save(&mut self) -> Result<()> {
        self.choose("Русский", "\r")?;
        self.choose(
            "Subscription URL or node link",
            &format!("http://127.0.0.1:{DIRECT}/sub\r"),
        )?;
        for label in [
            "Use a custom HWID",
            "Installation name",
            "Purpose (optional)",
            "HTTP only",
            "SOCKS5 port",
            "HTTP port",
        ] {
            self.choose(label, "\r")?;
        }
        self.choose("Custom URL", "jjjjjj\r")?;
        self.choose("Health check URL", &format!("{TARGET}\r"))?;
        for label in [
            "Active node check interval",
            "Backup node check interval",
            "Consecutive failures",
            "Request timeout",
            "Subscription refresh interval",
            "Choose resources for additional checks through the proxy?",
            "Email over a direct SMTP connection",
            "Exit without saving",
        ] {
            self.choose(label, "\r")?;
        }
        Ok(())
    }
}

impl Drop for Wizard {
    fn drop(&mut self) {
        let _ = killpg(Pid::from_raw(self.child.id() as i32), Signal::SIGKILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
