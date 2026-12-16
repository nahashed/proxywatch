use anyhow::{Result, ensure};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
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

// Each child must bind a port just released by its test. Keep sibling
// launches from claiming that same ephemeral port in parallel.
static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Monitor(Child);

impl Monitor {
    fn start(path: &Path) -> Result<(Self, u16)> {
        Self::start_with_url(path, "http://127.0.0.1:0/test")
    }

    fn start_with_url(path: &Path, url: &str) -> Result<(Self, u16)> {
        let _launch = LAUNCH.lock().unwrap();
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let settings = json!({
            "language": "en", "subscription_url": url,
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

#[test]
fn notice_only_refresh_preserves_the_previous_subscription() -> Result<()> {
    check_panel_notice(true)
}

#[test]
fn notice_only_first_refresh_reports_the_panel_message() -> Result<()> {
    check_panel_notice(false)
}

fn check_panel_notice(cached: bool) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path();
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let url = format!("http://{}/private-canary", server.local_addr()?);
    let cache = serde_json::to_vec(&json!({
        "source": url,
        "data": {"nodes":[{"name":"cached","outbound":{}}], "skipped":[]}
    }))?;
    let file = path.join("subscription.json");
    if cached {
        fs::write(&file, &cache)?;
    }
    let (mut monitor, _) = Monitor::start_with_url(path, &url)?;
    server.set_nonblocking(true)?;
    let start = Instant::now();
    let mut client = loop {
        ensure!(
            monitor.0.try_wait()?.is_none(),
            "monitor exited before requesting the subscription"
        );
        match server.accept() {
            Ok((client, _)) => break client,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(5) =>
            {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e.into()),
        }
    };
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    for line in BufReader::new(&client).lines() {
        if line?.is_empty() {
            break;
        }
    }
    let body = "proxies: [{name: Expired, type: vless, server: 0.0.0.0, port: 1}]";
    write!(
        client,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    drop(client);
    loop {
        let output = command(path).args(["status", "--json"]).output()?;
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        if report["status"] == "outage" && report["subscription_notices"] != json!([]) {
            assert_eq!(report["nodes_total"], usize::from(cached));
            assert_eq!(report["nodes_available"], 0);
            if cached {
                assert!(report["failure_stage"][0]["stage"].is_null());
            }
            assert_eq!(report["subscription_notices"], json!(["Expired"]));
            break;
        }
        ensure!(start.elapsed() < Duration::from_secs(10), "missing notice");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(command(path).arg("stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    let mut stderr = String::new();
    monitor
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)?;
    assert!(stderr.contains("Panel message: Expired"));
    assert!(!stderr.contains("private-canary"));
    if cached {
        assert_eq!(fs::read(file)?, cache);
    } else {
        assert!(!file.exists());
    }
    Ok(())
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

#[test]
fn crash_releases_the_engine_and_restart_reclaims_its_directory() -> Result<()> {
    use std::os::unix::{fs::symlink, net::UnixStream};

    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let _launch = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let unrelated = path.join("pwabcd12");
    fs::create_dir(&unrelated)?;
    fs::write(unrelated.join("api.sock.lock"), b"unrelated")?;
    symlink(&unrelated, path.join("pwefgh34"))?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let settings = json!({
        "manual_links": ["vless://00112233-4455-6677-8899-aabbccddeeff@127.0.0.1:1?encryption=none&type=tcp&security=none#local"],
        "xray_binary": binary, "http_port": port, "socks_port": null,
        "check_url": "http://127.0.0.1:1/probe", "timeout_seconds": 1
    });
    fs::write(path.join("settings.json"), serde_json::to_vec(&settings)?)?;
    let record = path.join("xray.runtime");
    let mut monitor = Monitor(command(path).arg("run").spawn()?);
    let start = Instant::now();
    let (old, mut stream) = loop {
        ensure!(
            monitor.0.try_wait()?.is_none(),
            "monitor exited before Xray started"
        );
        if let Ok(bytes) = fs::read(&record) {
            let owner: serde_json::Value = serde_json::from_slice(&bytes)?;
            let old = Path::new(owner["directory"].as_str().unwrap()).to_owned();
            if let Ok(stream) = UnixStream::connect(old.join("api.sock")) {
                break (old, stream);
            }
        }
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "Xray did not start"
        );
        thread::sleep(Duration::from_millis(10));
    };
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    drop(_launch);
    monitor.0.kill()?;
    monitor.0.wait()?;
    // On Darwin a new monitor reclaims its orphan at startup. On Linux the
    // connection must close before a replacement monitor even exists.
    #[cfg(target_os = "macos")]
    let (mut replacement, _) = Monitor::start(path)?;
    match stream.read_to_end(&mut Vec::new()) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => return Err(e.into()),
    }
    #[cfg(not(target_os = "macos"))]
    let (mut replacement, _) = Monitor::start(path)?;
    assert!(!old.exists());
    assert!(!record.exists());
    assert_eq!(fs::read(path.join("pwefgh34/api.sock.lock"))?, b"unrelated");
    assert!(command(path).arg("stop").output()?.status.success());
    assert!(replacement.0.wait()?.success());
    Ok(())
}

#[test]
fn legacy_socket_cleanup_requires_a_complete_idle_private_pair() -> Result<()> {
    use std::os::unix::{fs::symlink, net::UnixListener};

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mode = |p: &Path, bits| fs::set_permissions(p, fs::Permissions::from_mode(bits));
    mode(root, 0o700)?;
    let pair = |name: &str| -> Result<UnixListener> {
        let path = root.join(name);
        fs::create_dir(&path)?;
        mode(&path, 0o700)?;
        let listener = UnixListener::bind(path.join("api.sock"))?;
        mode(&path.join("api.sock"), 0o600)?;
        fs::write(path.join("api.sock.lock"), b"")?;
        mode(&path.join("api.sock.lock"), 0o644)?;
        Ok(listener)
    };
    let live = pair("pwActive")?;
    let preserved = [
        "pwLocked",
        "pwExtra1",
        "pwShared",
        "pwLoosE1",
        "pwLonGer1",
        "pwShort",
        "pwA-B321",
        "pwNonMT1",
        "pwSymln1",
        "pwSymln2",
        "pwHardL1",
        "pwFile11",
        "foreign",
    ];
    for name in preserved
        .into_iter()
        .chain(["pw123Abc", "pwNoLck1", "pwNoSck1"])
    {
        drop(pair(name)?);
    }
    let guard = fs::File::open(root.join("pwLocked/api.sock.lock"))?;
    fs2::FileExt::try_lock_exclusive(&guard)?;
    fs::write(root.join("pwExtra1/other"), b"keep")?;
    mode(&root.join("pwShared"), 0o755)?;
    mode(&root.join("pwLoosE1/api.sock"), 0o660)?;
    fs::write(root.join("pwNonMT1/api.sock.lock"), b"unrelated")?;
    symlink(root.join("foreign"), root.join("pwDirSym"))?;
    for (name, file) in [("pwSymln1", "api.sock"), ("pwSymln2", "api.sock.lock")] {
        let path = root.join(name).join(file);
        fs::remove_file(&path)?;
        symlink(root.join("foreign").join(file), path)?;
    }
    fs::hard_link(root.join("pwHardL1/api.sock.lock"), root.join("hard"))?;
    fs::remove_file(root.join("pwNoLck1/api.sock.lock"))?;
    fs::remove_file(root.join("pwNoSck1/api.sock"))?;
    fs::remove_file(root.join("pwFile11/api.sock"))?;
    fs::write(root.join("pwFile11/api.sock"), b"")?;

    let (mut monitor, _) = Monitor::start(root)?;
    assert!(!root.join("pw123Abc").exists());
    for name in preserved.into_iter().chain(["pwActive", "pwDirSym"]) {
        for file in ["api.sock", "api.sock.lock"] {
            assert!(root.join(name).join(file).exists(), "{name}/{file}");
        }
    }
    assert!(root.join("pwNoLck1/api.sock").exists());
    assert!(root.join("pwNoSck1/api.sock.lock").exists());
    assert_eq!(fs::read(root.join("pwExtra1/other"))?, b"keep");

    drop(live);
    drop(guard);
    let conflict = command(root).arg("run").output()?;
    assert!(!conflict.status.success());
    assert!(root.join("pwLocked/api.sock").exists());
    assert!(command(root).arg("stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());

    mode(root, 0o755)?;
    let (mut monitor, _) = Monitor::start(root)?;
    assert!(root.join("pwActive/api.sock").exists());
    assert!(command(root).arg("stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());

    mode(root, 0o700)?;
    let (mut monitor, _) = Monitor::start(root)?;
    assert!(!root.join("pwActive").exists() && !root.join("pwLocked").exists());
    assert!(command(root).arg("stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    Ok(())
}
