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
        .env_remove("PROXYWATCH_SETTINGS_FROM")
        .env_remove("WATCHDOG_PID")
        .env_remove("WATCHDOG_USEC")
        .env_remove("NOTIFY_SOCKET")
        .stderr(Stdio::null());
    cmd
}

// Do not let tests race for the same ephemeral port between bind and exec.
static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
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
    let launch = LAUNCH.lock().unwrap();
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
    drop(launch);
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

#[test]
fn settings_file_bootstraps_and_merges_on_each_start() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let source = path.join("patch.json");
    let saved = path.join("settings.json");
    let socket_path = path.join("notify");
    let socket = UnixDatagram::bind(&socket_path)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let _launch = LAUNCH.lock().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let initial = json!({
        "subscription_url":"http://127.0.0.1:0/test", "xray_binary":"/example/unavailable",
        "http_port":null, "socks_port":port, "fixed_node":"first", "excluded_nodes":["one", "two"],
        "proxy_auth":{"username":"nahashed","password":"first-canary"}
    });
    let patch = json!({"fixed_node":null, "excluded_nodes":["three"], "proxy_auth":{"password":"next-canary"}});
    for (idx, data) in [initial, patch.clone(), patch].into_iter().enumerate() {
        fs::write(&source, serde_json::to_vec(&data)?)?;
        let mut cmd = cli(path);
        cmd.env("NOTIFY_SOCKET", &socket_path)
            .env("PROXYWATCH_SETTINGS_FROM", path.join("missing"));
        match idx {
            0 => cmd.arg("run").env("PROXYWATCH_SETTINGS_FROM", &source),
            1 => cmd.args(["run", "--settings-from"]).arg(&source),
            _ => cmd.arg("--settings-from").arg(&source).arg("run"),
        };
        let mut monitor = Monitor(cmd.spawn()?);
        assert_eq!(notification(&socket)?, b"READY=1");
        let bytes = fs::read(&saved)?;
        assert_eq!(fs::metadata(&saved)?.permissions().mode() & 0o777, 0o600);
        let settings: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(settings["socks_port"], port);
        assert_eq!(settings["proxy_auth"]["username"], "nahashed");
        assert!(settings["proxy_auth"]["password"] == data["proxy_auth"]["password"]);
        assert_eq!(settings["excluded_nodes"], data["excluded_nodes"]);
        assert_eq!(settings["fixed_node"], data["fixed_node"]);
        fs::write(&source, br#"{"interval_seconds":123}"#)?;
        let conflict = cli(path)
            .arg("run")
            .arg("--settings-from")
            .arg(&source)
            .output()?;
        assert_eq!(conflict.status.code(), Some(1));
        assert!(bytes == fs::read(&saved)?);
        ensure!(cli(path).arg("stop").output()?.status.success());
        assert_eq!(notification(&socket)?, b"STOPPING=1");
        ensure!(monitor.0.wait()?.success());
    }
    Ok(())
}

#[test]
fn invalid_startup_settings_fail_closed_without_leaking_input() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let saved = path.join("settings.json");
    let source = path.join("secret-canary");
    let occupied = TcpListener::bind("127.0.0.1:0")?;
    let settings = serde_json::to_vec(&json!({
        "subscription_url": "http://127.0.0.1:0/test",
        "socks_port": occupied.local_addr()?.port(), "http_port": null
    }))?;
    fs::write(&saved, &settings)?;
    for invalid in [
        None,
        Some(r#"{"socks_port":"secret-canary"}"#),
        Some(r#"{"subscription_url":"secret-canary"}"#),
        Some(
            r#"{"proxy_auth":{"username":"nahashed","password":"secret-canary","password":"secret-canary"}}"#,
        ),
        Some(r#"{"unknown":"secret-canary"}"#),
        Some(r#"{"instance_description":"secret-canary","interval_seconds":0}"#),
        Some(r#"{"instance_description":"secret-canary""#),
    ] {
        if let Some(data) = invalid {
            fs::write(&source, data)?;
        }
        let output = cli(path)
            .arg("run")
            .env("PROXYWATCH_SETTINGS_FROM", &source)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        if invalid.is_none() {
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("Could not read the startup settings file")
            );
        }
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-canary"));
        assert!(fs::read(&saved)? == settings);
        assert!(!path.join("state.sqlite3").exists());
    }
    let status = cli(path)
        .env("PROXYWATCH_SETTINGS_FROM", &source)
        .args(["status", "--json"])
        .output()?;
    assert!(status.status.success());
    assert!(fs::read(&saved)? == settings);
    Ok(())
}
