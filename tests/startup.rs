use anyhow::{Result, ensure};
use serde_json::json;
use std::{
    fs,
    net::TcpListener,
    os::unix::net::UnixDatagram,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_proxywatch"));
    cmd.arg("--directory")
        .arg(dir)
        .env_remove("WATCHDOG_PID")
        .env_remove("WATCHDOG_USEC")
        .env_remove("NOTIFY_SOCKET")
        .stderr(Stdio::null());
    cmd
}

struct Monitor(Child);

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn notification(socket: &UnixDatagram) -> std::io::Result<Vec<u8>> {
    let mut buf = [0; 64];
    let size = socket.recv(&mut buf)?;
    Ok(buf[..size].to_vec())
}

#[test]
fn systemd_watchdog_follows_monitor_progress() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let socket_path = path.join("notify");
    let socket = UnixDatagram::bind(&socket_path)?;
    let panel = TcpListener::bind("127.0.0.1:0")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let settings = json!({
        "subscription_url": format!("http://{}/", panel.local_addr()?),
        "socks_port": port, "http_port": null, "xray_binary": "/example/unavailable"
    });
    fs::write(path.join("settings.json"), serde_json::to_vec(&settings)?)?;
    let mut monitor = Monitor(
        cli(path)
            .arg("run")
            .env("NOTIFY_SOCKET", socket_path)
            .env("WATCHDOG_USEC", "200000")
            .spawn()?,
    );
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    assert_eq!(notification(&socket)?, b"READY=1");
    assert!(path.join("state.sqlite3").exists());
    assert_eq!(
        cli(path).args(["status", "--check"]).status()?.code(),
        Some(1)
    );

    // The monitor is waiting for the panel. No independent timer should
    // report progress while the monitor itself cannot advance.
    socket.set_read_timeout(Some(Duration::from_millis(350)))?;
    assert!(matches!(
        notification(&socket).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    drop(panel);
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    assert_eq!(notification(&socket)?, b"WATCHDOG=1");
    ensure!(cli(path).arg("stop").output()?.status.success());
    loop {
        let message = notification(&socket)?;
        if message != b"WATCHDOG=1" {
            assert_eq!(message, b"STOPPING=1");
            break;
        }
    }
    ensure!(monitor.0.wait()?.success());
    Ok(())
}
