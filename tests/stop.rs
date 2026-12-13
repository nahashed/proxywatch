use anyhow::{Result, ensure};
use serde_json::json;
use std::{
    fs,
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn command(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proxywatch"));
    command.arg("--directory").arg(path);
    command
}

struct Monitor(Child);

impl Monitor {
    fn start(path: &Path) -> Result<(Self, u16)> {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let settings = json!({
            "language": "en", "subscription_url": "http://127.0.0.1:0/test",
            "xray_binary": "/example/unavailable", "socks_port": port, "http_port": null
        });
        fs::write(path.join("settings.json"), serde_json::to_vec(&settings)?)?;
        let mut monitor = Self(command(path).arg("run").stderr(Stdio::piped()).spawn()?);
        let start = Instant::now();
        while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
            ensure!(
                monitor.0.try_wait()?.is_none(),
                "monitor exited before binding"
            );
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "monitor did not start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        Ok((monitor, port))
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn stops_only_the_selected_run_and_persists_its_final_state() -> Result<()> {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    // A monitor killed without cleanup can leave its old FIFO behind.
    nix::unistd::mkfifo(&a.path().join("daemon.stop"), nix::sys::stat::Mode::S_IRWXU)?;
    let (mut first, port_a) = Monitor::start(a.path())?;
    let (mut other, port_b) = Monitor::start(b.path())?;
    let original_settings = fs::read(a.path().join("settings.json"))?;
    let pipe = a.path().join("daemon.stop");
    assert_eq!(fs::metadata(&pipe)?.permissions().mode() & 0o777, 0o600);
    let stopped = command(a.path()).arg("stop").output()?;
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(first.0.wait()?.success());
    assert!(!pipe.exists());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port_a)).is_ok());
    assert!(other.0.try_wait()?.is_none());
    TcpStream::connect((Ipv4Addr::LOCALHOST, port_b))?;
    assert_eq!(fs::read(a.path().join("settings.json"))?, original_settings);
    let status = command(a.path()).args(["status", "--json"]).output()?;
    let report: serde_json::Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(report["status"], "stopped");
    assert!(command(a.path()).arg("stop").output()?.status.success());
    assert!(command(b.path()).arg("stop").output()?.status.success());
    assert!(other.0.wait()?.success());
    let missing = a.path().join("absent");
    assert!(command(&missing).arg("stop").output()?.status.success());
    assert!(!missing.exists());
    Ok(())
}
