use anyhow::{Result, ensure};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use reqwest::{Proxy, blocking::Client};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

// Both fixtures release ephemeral ports for their child processes to bind.
// Prevent another fixture from claiming a released port during launch.
static LAUNCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
const WAIT: Duration = Duration::from_secs(15);
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            // Let the monitor stop its own Xray on test failures, including on macOS.
            let _ = kill(Pid::from_raw(self.0.id() as i32), Signal::SIGTERM);
            let _ = self.0.wait();
        }
    }
}

fn wait(mut condition: impl FnMut() -> bool) -> Result<()> {
    let start = Instant::now();
    while !condition() {
        ensure!(
            start.elapsed() < WAIT,
            "timed out waiting for the test server"
        );
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn cli(dir: &Path, action: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_proxywatch"));
    cmd.arg("--directory")
        .arg(dir)
        .arg(action)
        .stdin(Stdio::null());
    cmd
}

// Serve local probes until the test drops its sender.
fn origin() -> Result<(String, mpsc::Sender<()>)> {
    marked_origin("default")
}

fn marked_origin(marker: &'static str) -> Result<(String, mpsc::Sender<()>)> {
    serve_origin(TcpListener::bind("127.0.0.1:0")?, marker)
}

fn serve_origin(listener: TcpListener, marker: &'static str) -> Result<(String, mpsc::Sender<()>)> {
    switchable_origin(listener, marker, Arc::new(AtomicBool::new(true)))
}
fn switchable_origin(
    listener: TcpListener,
    marker: &'static str,
    online: Arc<AtomicBool>,
) -> Result<(String, mpsc::Sender<()>)> {
    let url = format!("http://{}/check", listener.local_addr()?);
    listener.set_nonblocking(true)?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || -> Result<()> {
        while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_millis(5)) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(WAIT))?;
                    let mut hold = false;
                    for line in BufReader::new(&stream).lines() {
                        let line = line?;
                        hold |= line.starts_with("GET /hold ");
                        if line.is_empty() {
                            break;
                        }
                    }
                    if !online.load(Ordering::Relaxed) {
                        stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                        continue;
                    }
                    if hold {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx")?;
                        thread::spawn(move || {
                            let _ = stream.read(&mut [0]);
                        });
                        continue;
                    }
                    write!(
                        stream,
                        "HTTP/1.1 204 No Content\r\nX-Edge: {marker}\r\nConnection: close\r\n\r\n"
                    )?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    });
    Ok((url, tx))
}

fn edge(binary: &str) -> Result<(Process, String)> {
    edge_to(binary, None)
}

fn edge_to(binary: &str, target: Option<&str>) -> Result<(Process, String)> {
    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let mut config = json!({
        "inbounds":[{"protocol":"vless","listen":"127.0.0.1","port":addr.port(),
            "settings":{"clients":[{"id":UUID}],"decryption":"none"}}],
        "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
            {"action":"allow","ip":["127.0.0.1/32"]},{"action":"block","ip":["0.0.0.0/0","::/0"]}
        ]}}]
    });
    if let Some(url) = target {
        let port = reqwest::Url::parse(url)?.port().unwrap();
        config["outbounds"][0]["settings"]["redirect"] = json!(format!("127.0.0.1:{port}"));
    }
    let mut child = Process(
        Command::new(binary)
            .args(["run", "-format", "json", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?,
    );
    serde_json::to_writer(child.0.stdin.take().unwrap(), &config)?;
    wait(|| TcpStream::connect(addr).is_ok())?;
    Ok((
        child,
        format!("vless://{UUID}@{addr}?encryption=none&type=tcp&security=none#local"),
    ))
}

fn connect_http(port: u16, addr: std::net::SocketAddr) -> Result<TcpStream> {
    let mut client = TcpStream::connect(("127.0.0.1", port))?;
    client.set_read_timeout(Some(WAIT))?;
    write!(client, "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n")?;
    let mut lines = BufReader::new(&client).lines();
    assert!(lines.next().unwrap()?.starts_with("HTTP/1.1 200"));
    for line in lines {
        if line?.is_empty() {
            break;
        }
    }
    Ok(client)
}

fn tunnel(port: u16) -> Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = connect_http(port, listener.local_addr()?)?;
    client.write_all(b"a")?;
    listener.set_nonblocking(true)?;
    let mut peer = None;
    wait(|| {
        peer = listener.accept().ok();
        peer.is_some()
    })?;
    let mut server = peer.unwrap().0;
    server.set_nonblocking(false)?;
    server.set_read_timeout(Some(WAIT))?;
    let mut data = [0];
    server.read_exact(&mut data)?;
    assert_eq!(&data, b"a");
    Ok((client, server))
}

#[test]
fn lost_uplink_preserves_health_and_recovers_through_the_real_node() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch_guard = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let settings = path.join("settings.json");
    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let url = format!("http://{addr}/check");
    let (_edge, link) = edge(&binary)?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let initial = json!({
        "manual_links":[link], "xray_binary":binary, "http_port":port, "socks_port":null,
        "check_url":url, "control_url":url, "interval_seconds":1, "timeout_seconds":1,
        "routing":{"direct":["127.0.0.1/32"]},"internet_check_urls":[url],
        "freeze_backoff_seconds":[3600]
    });
    fs::write(&settings, initial.to_string())?;
    let _monitor = Process(cli(path, "run").spawn()?);
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let status = || {
        api.get("http://localhost/v1/status")
            .send()?
            .json::<Value>()
    };
    wait(|| status().is_ok_and(|s| s["internet"] == false))?;
    drop(launch_guard);
    let response: Value = api.get("http://localhost/v1/nodes").send()?.json()?;
    let node = &response["nodes"][0];
    assert!(node.is_object());
    assert!(node["failure_stage"].is_null() && node["retry_at"].is_null());
    assert_eq!(status()?["status"], "outage");
    let (_, _online) = serve_origin(TcpListener::bind(addr)?, "restored")?;
    wait(|| status().is_ok_and(|s| s["status"] == "healthy" && s["internet"].is_null()))?;
    Ok(())
}

#[test]
fn reload_is_atomic_and_keeps_an_unaffected_tunnel_open() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch_guard = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let settings = path.join("settings.json");
    let (url, _origin) = origin()?;
    let (_edge, link) = edge(&binary)?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let initial = json!({
        "manual_links":[link], "xray_binary":binary, "http_port":port, "socks_port":null,
        "routing":{"block":["domain:blocked.invalid"]},
        "check_url":url, "control_url":url, "interval_seconds":2, "timeout_seconds":3
    });
    fs::write(&settings, initial.to_string())?;
    let log = path.join("monitor.log");
    let file = fs::File::create(&log)?;
    let mut monitor = Process(
        cli(path, "run")
            .stdout(file.try_clone()?)
            .stderr(file)
            .spawn()?,
    );
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let status = || {
        api.get("http://localhost/v1/status")
            .send()?
            .json::<Value>()
    };
    let reload = |code: u16| -> Result<Value> {
        let r = api
            .post("http://localhost/v1/reload")
            .json(&json!({}))
            .send()?;
        assert_eq!(r.status().as_u16(), code);
        let body: Value = r.json()?;
        assert_eq!(body["schema_version"], 1);
        assert!(!body.to_string().contains("private-canary"));
        Ok(body)
    };
    wait(|| status().is_ok_and(|s| s["status"] == "healthy"))?;
    drop(launch_guard);
    let (mut client, mut server) = tunnel(port)?;
    let proxy = Client::builder()
        .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?)
        .timeout(Duration::from_secs(3))
        .build()?;
    let reachable = || proxy.get(&url).send().is_ok_and(|r| r.status() == 204);
    assert!(reachable());

    let origin_port = reqwest::Url::parse(&url)?.port().unwrap();
    let by_ip = || -> Result<bool> {
        let mut stream = connect_http(port, ([127, 0, 0, 1], origin_port).into())?;
        stream.write_all(b"GET /check HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n")?;
        let mut status = String::new();
        match BufReader::new(stream).read_line(&mut status) {
            Ok(0) => Ok(false),
            Err(err) if err.kind() == ErrorKind::ConnectionReset => Ok(false),
            result => {
                result?;
                ensure!(status.starts_with("HTTP/1.1 204"));
                Ok(true)
            }
        }
    };
    assert!(by_ip()?);
    let mut sniffing = initial.clone();
    sniffing["sniffing"] = json!(true);
    fs::write(&settings, sniffing.to_string())?;
    reload(200)?;
    assert!(!by_ip()?);
    fs::write(&settings, initial.to_string())?;
    reload(200)?;
    assert!(by_ip()?);

    fs::write(&settings, br#"{"private-canary":"#)?;
    assert_eq!(reload(400)?["error"], "invalid_settings");
    let mut changed = initial.clone();
    let blocked = reqwest::Url::parse(&url)?.port().unwrap();
    changed["routing"] = json!({"block":[format!("port:{blocked}")]});
    changed["services"] = json!([{"name":"Example","own_route":true,"domains":["domain:example.invalid"],"interval_seconds":2,"check_url":url}]);
    let mut conflict = changed.clone();
    conflict["proxy_auth"] = json!({"username":"fixture","password":"private-canary"});
    conflict["http_port"] = json!(port - 1);
    fs::write(&settings, conflict.to_string())?;
    let reply = reload(409)?;
    assert_eq!(reply["error"], "restart_required");
    let fields = reply["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 2);
    assert!(fields.contains(&json!("proxy_auth")) && fields.contains(&json!("http_port")));
    let cli_error = cli(path, "reload").output()?;
    assert!(!cli_error.status.success());
    assert!(!String::from_utf8(cli_error.stderr)?.contains("private-canary"));
    assert!(!String::from_utf8(cli_error.stdout)?.contains("private-canary"));
    assert_eq!(status()?["services"], json!([]));
    assert!(reachable());

    // Never install new rules if the new source fails. This local resource
    // responds with a 204, not a subscription.
    let mut broken = changed.clone();
    broken["subscription_url"] = json!(url);
    broken["manual_links"] = json!([]);
    fs::write(&settings, broken.to_string())?;
    assert_eq!(reload(409)?["error"], "reload_failed");
    assert!(reachable());

    let mut added = initial.clone();
    let (_other, other_link) = edge(&binary)?;
    let other = other_link.replace("#local", "#other");
    added["manual_links"]
        .as_array_mut()
        .unwrap()
        .push(json!(other));
    added["excluded_nodes"] = json!(["other"]);
    added["connection_pacing"] = json!({"max_new":3,"window_ms":150});
    added["interval_seconds"] = json!(1);
    fs::write(&settings, added.to_string())?;
    assert_eq!(reload(200)?["reloaded"], true);
    let cache: Value = serde_json::from_slice(&fs::read(path.join("subscription.json"))?)?;
    assert_eq!(cache["data"]["nodes"].as_array().unwrap().len(), 2);
    assert!(reachable());

    // Enable balancing on the running monitor. The original local tunnel
    // stays open throughout both rule replacements and the later pin.
    let mut balanced = added.clone();
    balanced["balance"] = json!({"mode":"round_robin","max_nodes":2});
    balanced["excluded_nodes"] = json!([]);
    fs::write(&settings, balanced.to_string())?;
    assert_eq!(reload(200)?["reloaded"], true);
    let nodes = || api.get("http://localhost/v1/nodes").send()?.json::<Value>();
    wait(|| nodes().is_ok_and(|n| n["nodes"][1]["available"] == true))?;
    let open = (0..4).map(|_| tunnel(port)).collect::<Result<Vec<_>>>()?;
    let counts = |a, b| {
        nodes().is_ok_and(|n| {
            n["nodes"][0]["active_sessions"] == a && n["nodes"][1]["active_sessions"] == b
        })
    };
    wait(|| counts(3, 2))?;
    let choose = |body: Value| api.post("http://localhost/v1/route").json(&body).send();
    let busy = choose(json!({"node":"local"}))?;
    assert_eq!(busy.status(), 409);
    assert_eq!(busy.json::<Value>()?["active_sessions"], 2);
    assert_eq!(
        choose(json!({"node":"local","sessions":"keep"}))?.status(),
        202
    );
    wait(|| nodes().is_ok_and(|n| n["nodes"][1]["available"].is_null()))?;
    let pinned = (0..2).map(|_| tunnel(port)).collect::<Result<Vec<_>>>()?;
    wait(|| counts(5, 2))?;
    drop((pinned, open));

    fs::write(&settings, changed.to_string())?;
    assert_eq!(reload(200)?["reloaded"], true);
    wait(|| status().is_ok_and(|s| s["services"][0]["available"] == true))?;
    assert!(!reachable());
    fs::write(&settings, initial.to_string())?;
    assert!(cli(path, "reload").output()?.status.success());
    wait(|| status().is_ok_and(|s| s["services"] == json!([])) && reachable())?;
    fs::write(&settings, changed.to_string())?;
    kill(Pid::from_raw(monitor.0.id() as i32), Signal::SIGHUP)?;
    wait(|| status().is_ok_and(|s| s["services"][0]["available"] == true))?;
    assert!(!reachable());

    server.write_all(b"b")?;
    let mut data = [0];
    client.read_exact(&mut data)?;
    assert_eq!(&data, b"b");
    added["fixed_node"] = json!("other");
    added["excluded_nodes"] = json!(["local"]);
    fs::write(&settings, added.to_string())?;
    assert_eq!(reload(200)?["reloaded"], true);
    wait(|| status().is_ok_and(|s| s["active"] == "other") && reachable())?;
    let mut api_move = added;
    api_move["api"] = json!({"listen":null});
    fs::write(&settings, api_move.to_string())?;
    let rejected = cli(path, "reload").output()?;
    assert_eq!(rejected.status.code(), Some(1));
    let error: Value = serde_json::from_slice(&rejected.stderr)?;
    assert_eq!(error["fields"], json!(["api"]));
    assert!(reachable());
    assert!(cli(path, "stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    assert!(!fs::read_to_string(log)?.contains("private-canary"));
    Ok(())
}

#[test]
fn moving_service_domains_to_main_recovers_after_a_failed_rule_update() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let (url, _origin) = origin()?;
    let (_edge, link) = edge(&binary)?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let wrapper = path.join("xray");
    // Reject one rule replacement but let Xray handle rollback and retry.
    fs::write(
        &wrapper,
        r#"#!/bin/sh
if [ "$1" = api ] && [ "$2" = adrules ] && [ -f "$0.reject" ]; then
    rm "$0.reject"
    echo private-canary >&2
    exit 1
fi
exec "$PROXYWATCH_TEST_XRAY" "$@"
"#,
    )?;
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700))?;
    let mut config = json!({
        "manual_links":[link], "xray_binary":wrapper, "http_port":port,"socks_port":null,
        "check_url":url,"control_url":url,
        "services":[
            {"name":"One","own_route":true,"check_url":url,"interval_seconds":60,"domains":["domain:one.invalid"]},
            {"name":"Two","own_route":true,"check_url":url,"interval_seconds":60,"domains":["domain:two.invalid"]}
        ]
    });
    let settings = path.join("settings.json");
    fs::write(&settings, config.to_string())?;
    let _monitor = Process(cli(path, "run").stdout(Stdio::null()).spawn()?);
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let status = || {
        api.get("http://localhost/v1/status")
            .send()?
            .json::<Value>()
    };
    wait(|| {
        status().is_ok_and(|s| s["status"] == "healthy" && s["services"][1]["available"] == true)
    })?;
    drop(launch);

    config["services"] = json!([]);
    config["routing"] = json!({"proxy":["domain:one.invalid","domain:two.invalid"]});
    fs::write(settings, config.to_string())?;
    fs::write(path.join("xray.reject"), "")?;
    let response = api
        .post("http://localhost/v1/reload")
        .json(&json!({}))
        .send()?;
    assert_eq!(response.status(), 409);
    assert_eq!(
        response.json::<Value>()?,
        json!({"schema_version":1,"error":"reload_failed","stage":"xray_routes"})
    );
    assert_eq!(status()?["services"].as_array().unwrap().len(), 2);
    let retry = cli(path, "reload").output()?;
    assert!(retry.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&retry.stdout)?["reloaded"],
        true
    );
    wait(|| status().is_ok_and(|s| s["status"] == "healthy" && s["services"] == json!([])))?;
    Ok(())
}

#[test]
fn empty_node_filter_rejects_reload_and_refresh_without_replacing_the_raw_cache() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let file = path.join("settings.json");
    let source = TcpListener::bind("127.0.0.1:0")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let config = json!({
        "subscription_url":format!("http://{}/",source.local_addr()?),
        "subscription_format":"links",
        "node_filter":{"include":["EU-*"]},
        "xray_binary":path.join("missing"),
        "http_port":port, "socks_port":null, "interval_seconds":2, "timeout_seconds":3
    });
    fs::write(&file, config.to_string())?;
    let log = path.join("monitor.log");
    let mut monitor = Process(
        cli(path, "run")
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    );
    source.set_nonblocking(true)?;
    let serve = |body: &str| -> Result<()> {
        let mut connection = None;
        wait(|| {
            connection = source.accept().ok();
            connection.is_some()
        })?;
        let mut stream = connection.unwrap().0;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(WAIT))?;
        for line in BufReader::new(&stream).lines() {
            if line?.is_empty() {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(())
    };
    let mut body = String::from("hy2://fixture@127.0.0.1:443#EU-One");
    for i in 1..500 {
        body.push_str(&format!("\nhy2://fixture@127.0.0.1:{}#US-{i}", 443 + i));
    }
    serve(&body)?;
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let nodes = || -> Result<Value> { Ok(api.get("http://localhost/v1/nodes").send()?.json()?) };
    wait(|| nodes().is_ok_and(|v| v["nodes"][0]["name"] == "EU-One"))?;
    assert_eq!(nodes()?["nodes"].as_array().unwrap().len(), 1);
    let cache = path.join("subscription.json");
    let saved = fs::read(&cache)?;
    let raw: Value = serde_json::from_slice(&saved)?;
    assert_eq!(raw["data"]["nodes"].as_array().unwrap().len(), 500);
    let mut rejected = config.clone();
    rejected["node_filter"]["include"] = json!(["private-canary"]);
    fs::write(&file, rejected.to_string())?;
    let error = cli(path, "reload").output()?;
    assert!(!error.status.success());
    let message = String::from_utf8(error.stderr)?;
    assert!(message.contains("node_filter") && !message.contains("private-canary"));
    fs::write(&file, config.to_string())?;
    assert!(cli(path, "refresh").output()?.status.success());
    serve("hy2://fixture@127.0.0.1:444#US-Other")?;
    wait(|| fs::read_to_string(&log).is_ok_and(|s| s.contains("node_filter")))?;
    assert_eq!(fs::read(&cache)?, saved);
    assert_eq!(nodes()?["nodes"][0]["name"], "EU-One");
    assert!(cli(path, "stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    Ok(())
}

#[test]
fn dedicated_service_ports_follow_pins_and_block_rules_across_reorders() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let settings = path.join("settings.json");
    let init_guard = LAUNCH.lock().unwrap();
    let (first, _one) = marked_origin("one")?;
    let (second, _two) = marked_origin("two")?;
    let (_a, a) = edge_to(&binary, Some(&first))?;
    let (_b, b) = edge_to(&binary, Some(&second))?;
    let reserved = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let port = |i: usize| reserved[i].local_addr().unwrap().port();
    let (main, http, socks, alternate) = (port(0), port(1), port(2), port(3));
    let mut config = json!({
        "manual_links":[a,b.replace("#local","#other")], "xray_binary":binary,
        "http_port":main, "socks_port":null, "proxy_auth":{"username":"a","password":"b"},
        "check_url":first,"control_url":first,"interval_seconds":5,"timeout_seconds":2,
        "routing":{"block":["port:9"],"direct":["127.0.0.1/32"]},
        "services":[
            {"name":"One","own_route":true,"interval_seconds":2,"check_url":first,
             "fixed_node":"local","listen":{"http_port":http}},
            {"name":"Two","own_route":true,"interval_seconds":2,"check_url":second,
             "fixed_node":"other","listen":{"socks_port":socks,"http_port":alternate}}
        ]
    });
    fs::write(&settings, config.to_string())?;
    drop(reserved);
    let mut monitor = Process(
        cli(path, "run")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let ready = || {
        api.get("http://localhost/v1/status")
            .send()
            .and_then(|r| r.json::<Value>())
            .is_ok_and(|v| {
                v["status"] == "healthy"
                    && v["services"][0]["available"] == true
                    && v["services"][1]["available"] == true
            })
    };
    wait(ready)?;
    let through = |scheme: &str, port, auth| -> Result<Client> {
        let proxy = Proxy::all(format!("{scheme}://127.0.0.1:{port}"))?;
        Ok(Client::builder()
            .no_proxy()
            .proxy(if auth {
                proxy.basic_auth("a", "b")
            } else {
                proxy
            })
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(2))
            .build()?)
    };
    drop(init_guard);
    let http_one = through("http", http, true)?;
    let http_two = through("http", alternate, true)?;
    let socks_two = through("socks5h", socks, true)?;
    let via = |client: &Client| -> Option<String> {
        let reply = client.get(&first).send().ok()?;
        Some(reply.headers().get("x-edge")?.to_str().ok()?.to_owned())
    };
    assert_eq!(
        through("http", http, false)?.get(&first).send()?.status(),
        407
    );
    assert!(via(&through("socks5h", socks, false)?).is_none());
    let verify = || {
        assert_eq!(via(&http_one).as_deref(), Some("one"));
        assert_eq!(via(&http_two).as_deref(), Some("two"));
        assert_eq!(via(&socks_two).as_deref(), Some("two"));
        for client in [&http_one, &socks_two] {
            assert!(
                !client
                    .get("http://127.0.0.1:9/")
                    .send()
                    .is_ok_and(|r| r.status().is_success())
            );
        }
    };
    verify();
    let reload = |config: &Value, expected: u16| -> Result<Value> {
        fs::write(&settings, config.to_string())?;
        let reply = api
            .post("http://localhost/v1/reload")
            .json(&json!({}))
            .send()?;
        assert_eq!(reply.status().as_u16(), expected);
        Ok(reply.json()?)
    };
    // Each dedicated route can use a pool disjoint from the main one.
    let mut filtered = config.clone();
    filtered["node_filter"] = json!({"include":["loc*"]});
    filtered["services"][1]["node_filter"] = json!({"include":["OTH*"]});
    filtered["services"][1]["fixed_node"] = Value::Null;
    reload(&filtered, 200)?;
    wait(|| via(&http_one).as_deref() == Some("one") && via(&socks_two).as_deref() == Some("two"))?;
    verify();
    reload(&config, 200)?;
    wait(|| via(&socks_two).as_deref() == Some("two"))?;
    let mut held = socks_two
        .get(first.replace("/check", "/hold"))
        .timeout(WAIT)
        .send()?;
    let mut data = [0];
    held.read_exact(&mut data)?;
    assert_eq!(data, *b"x");
    config["services"].as_array_mut().unwrap().reverse();
    reload(&config, 200)?;
    // A full rule replacement blocks new streams until service probes reapply their selections.
    wait(|| via(&http_one).as_deref() == Some("one") && via(&socks_two).as_deref() == Some("two"))?;
    verify();
    let mut changed = config.clone();
    changed["services"][0]["name"] = json!("Renamed");
    assert_eq!(reload(&changed, 409)?["fields"], json!(["services"]));
    changed = config.clone();
    changed["services"][0]["listen"]
        .as_object_mut()
        .unwrap()
        .remove("socks_port");
    assert_eq!(reload(&changed, 409)?["fields"], json!(["services"]));
    verify();
    fs::write(&settings, config.to_string())?;
    // Let completed HTTP requests leave the relay. Only the held SOCKS stream remains.
    wait(|| {
        api.get("http://localhost/v1/nodes")
            .send()
            .and_then(|r| r.json::<Value>())
            .is_ok_and(|v| {
                v["nodes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n["active_sessions"].as_u64().unwrap())
                    .sum::<u64>()
                    == 1
            })
    })?;
    let conflict = api
        .post("http://localhost/v1/services/Two/route")
        .json(&json!({"node":"local"}))
        .send()?;
    assert_eq!(conflict.status(), 409);
    assert_eq!(conflict.json::<Value>()?["active_sessions"], 1);
    let change = api
        .post("http://localhost/v1/services/Two/route")
        .json(&json!({"node":"local","sessions":"close"}))
        .send()?;
    assert_eq!(change.status(), 202);
    assert!(held.read_exact(&mut data).is_err());
    wait(|| via(&socks_two).as_deref() == Some("one"))?;
    assert_eq!(via(&http_two).as_deref(), Some("one"));
    // A missing pin must not leak traffic through the main or explicit direct route.
    config["services"][0]["fixed_node"] = json!("missing");
    reload(&config, 200)?;
    wait(|| via(&http_one).as_deref() == Some("one"))?;
    assert!(via(&http_two).is_none());
    assert!(via(&socks_two).is_none());
    assert!(cli(path, "stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    Ok(())
}

#[test]
fn geo_update_keeps_tunnels_and_marks_data_pending_until_xray_restarts() -> Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::DirBuilderExt;

    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch_guard = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let (url, _origin) = origin()?;
    let (_edge, link) = edge(&binary)?;
    let source = TcpListener::bind("127.0.0.1:0")?;
    source.set_nonblocking(true)?;
    let base = format!("http://{}/private-canary", source.local_addr()?);
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let port = reservation.local_addr()?.port();
    // A minimal GeoIPList, with a different loopback /32 after publication.
    let old = b"\x0a\x0e\x0a\x02ZZ\x12\x08\x0a\x04\x7f\x00\x00\x02\x10\x20";
    let mut next = *old;
    next[13] = 3;
    let dir_geo = path.join("geo");
    fs::DirBuilder::new().mode(0o700).create(&dir_geo)?;
    let geoip = dir_geo.join("geoip.dat");
    fs::write(&geoip, old)?;
    let settings = json!({
        "manual_links":[link],"xray_binary":binary,"http_port":port,"socks_port":null,
        "check_url":url,"control_url":url,"interval_seconds":1,"timeout_seconds":3,
        "freeze_backoff_seconds":[1], "routing":{"block":["geoip:zz"]},
        "geo_update":{"interval_hours":1,"sources":[{"file":"geoip.dat",
            "url":format!("{base}/geoip.dat"),"sha256_url":format!("{base}/geoip.dat.sha256sum")}]}
    });
    fs::write(path.join("settings.json"), serde_json::to_vec(&settings)?)?;
    let log = path.join("log");
    let launch = |reserved: Option<TcpListener>| -> Result<Process> {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        let mut command = cli(path, "run");
        command.stdout(file.try_clone()?).stderr(file);
        drop(reserved);
        Ok(Process(command.spawn()?))
    };
    let status = || -> Result<Value> {
        // Status briefly takes a shared daemon.lock. The monitor publishes its
        // endpoint only after acquiring the exclusive lock on each launch.
        ensure!(path.join("api.runtime").exists());
        let output = cli(path, "status").arg("--json").output()?;
        ensure!(output.status.success());
        ensure!(!String::from_utf8_lossy(&output.stdout).contains("private-canary"));
        let record: Value = serde_json::from_slice(&output.stdout)?;
        assert_ne!(record["geo_update"]["success"], false);
        Ok(record)
    };
    let wait_running = |monitor: &mut Process, ready: &mut dyn FnMut() -> bool| -> Result<()> {
        wait(|| !matches!(monitor.0.try_wait(), Ok(None)) || ready())?;
        if let Some(exit) = monitor.0.try_wait()? {
            // Never include a raw log line or the source URL in test output.
            let text = fs::read_to_string(&log).unwrap_or_default();
            ensure!(
                !text.contains("private-canary"),
                "private URL leaked to monitor log"
            );
            let reason = if text.contains(&format!("Local port {port} is unavailable")) {
                "HTTP port unavailable"
            } else if text.contains("lock file is unavailable") {
                "daemon lock unavailable"
            } else {
                "unexpected exit"
            };
            anyhow::bail!(
                "monitor exited ({exit}): {reason}, log lines={}",
                text.lines().count()
            );
        }
        Ok(())
    };
    let mut monitor = launch(Some(reservation))?;
    wait_running(&mut monitor, &mut || {
        status().is_ok_and(|s| s["status"] == "healthy")
    })
    .with_context(|| {
        let record = status().unwrap_or_default();
        format!(
            "initial Xray start. Process={:?}, state={}, failure={}, errors={}",
            monitor.0.try_wait(),
            record["status"],
            record["failure_stage"][0]["stage"],
            fs::read_to_string(&log)
                .map(|s| s.lines().count())
                .unwrap_or(0)
        )
    })?;
    drop(launch_guard);
    let (mut client, mut server) = tunnel(port)?;
    let sum: String = ring::digest::digest(&ring::digest::SHA256, &next)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for body in [format!("{sum}  geoip.dat\n").into_bytes(), next.to_vec()] {
        let mut connection = None;
        wait_running(&mut monitor, &mut || {
            connection = source.accept().ok();
            connection.is_some()
        })
        .context("HTTP request through the node")?;
        let (mut stream, _) = connection.unwrap();
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(WAIT))?;
        for line in BufReader::new(&stream).lines() {
            let line = line?;
            if line.is_empty() {
                break;
            }
            assert!(
                !line
                    .to_ascii_lowercase()
                    .starts_with("proxy-authorization:")
            );
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(&body)?;
    }
    wait_running(&mut monitor, &mut || {
        status().is_ok_and(|s| s["geo_update"]["restart_required"] == true)
    })
    .context("verified data publication")?;
    let saved = status()?["geo_update"].clone();
    assert_eq!(saved["success"], true);
    assert_eq!(fs::read(&geoip)?, next);
    server.write_all(b"x")?;
    let mut reply = [0];
    client.read_exact(&mut reply)?;
    assert_eq!(reply, *b"x");
    drop((client, server));
    // Keep other fixtures from claiming this port between stop and restart.
    let restart_guard = LAUNCH.lock().unwrap();
    assert!(cli(path, "stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());

    let mut monitor = launch(None)?;
    wait_running(&mut monitor, &mut || {
        status()
            .is_ok_and(|s| s["status"] == "healthy" && s["geo_update"]["restart_required"] == false)
    })
    .context("Xray start with new data")?;
    drop(restart_guard);
    assert_eq!(status()?["geo_update"]["checked_at"], saved["checked_at"]);
    assert!(source.accept().is_err());
    assert!(cli(path, "stop").output()?.status.success());
    assert!(monitor.0.wait()?.success());
    assert!(!fs::read_to_string(log)?.contains("private-canary"));
    Ok(())
}

#[test]
fn clash_switches_through_the_monitor_and_keeps_an_open_tunnel() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let guard = LAUNCH.lock().unwrap();
    let (url, _origin) = origin()?;
    let (_first, first) = edge(&binary)?;
    let (_second, second) = edge(&binary)?;
    let (_third, third) = edge(&binary)?;
    let dedicated = TcpListener::bind("127.0.0.1:0")?;
    let service_port = dedicated.local_addr()?.port();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let dashboard = TcpListener::bind("127.0.0.1:0")?;
    let address = dashboard.local_addr()?;
    let secret = path.join("dashboard.key");
    fs::write(&secret, "test-canary")?;
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
    let settings = path.join("settings.json");
    let initial = json!({
        "manual_links":[first,second.replace("#local","#other"),third.replace("#local","#service-only")],
        "balance":{"mode":"round_robin","max_nodes":2},
        "node_filter":{"exclude":["service-only"]},
        "services":[{"name":"canary-service","check_url":url,"interval_seconds":1,"own_route":true,
            "listen":{"http_port":service_port},"node_filter":{"include":["*"]}}],
        "xray_binary":binary,"http_port":port,"socks_port":null,
        "interval_seconds":1,"reserve_interval_seconds":1,"timeout_seconds":3,
        "check_url":url,"control_url":url,
        "clash_api":{"listen":address.to_string(),"secret_file":secret}
    });
    fs::write(&settings, initial.to_string())?;
    drop((listener, dashboard, dedicated));
    let _monitor = Process(
        cli(path, "run")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let api = Client::builder().no_proxy().timeout(WAIT).build()?;
    let get = |endpoint: &str| -> Result<Value> {
        let response = api
            .get(format!("http://{address}/{endpoint}"))
            .bearer_auth("test-canary")
            .send()?
            .error_for_status()?
            .text()?;
        ensure!(!response.contains("canary") && !response.contains(UUID));
        Ok(serde_json::from_str(&response)?)
    };
    wait(|| {
        get("proxies/Main").is_ok_and(|group| group["now"].as_str().is_some_and(|s| !s.is_empty()))
    })?;
    drop(guard);
    let group = get("proxies/Main")?;
    assert_eq!(group["balance"]["mode"], "round_robin");
    assert_eq!(group["all"].as_array().unwrap().len(), 2);
    let service = get("proxies/Service%201")?;
    assert_eq!(service["all"].as_array().unwrap().len(), 3);
    let service_only = service["all"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| !group["all"].as_array().unwrap().contains(n))
        .unwrap();
    let service_delays = get("group/Service%201/delay?timeout=10000")?;
    assert_eq!(service_delays.as_object().unwrap().len(), 3);
    assert!(
        service_delays[service_only.as_str().unwrap()]
            .as_u64()
            .unwrap()
            > 0
    );
    let denied = api
        .put(format!("http://{address}/proxies/Main"))
        .bearer_auth("test-canary")
        .json(&json!({"name":service_only}))
        .send()?;
    assert_eq!(denied.status(), 409);
    let next = group["all"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| **n != group["now"])
        .unwrap();
    let delays = get("group/Main/delay?timeout=10000")?;
    assert_eq!(delays.as_object().unwrap().len(), 2);
    assert!(delays[next.as_str().unwrap()].as_u64().unwrap() > 0);
    let (mut client, mut server) = tunnel(port)?;
    let response = api
        .put(format!("http://{address}/proxies/Main"))
        .bearer_auth("test-canary")
        .json(&json!({"name":next}))
        .send()?;
    assert_eq!(response.status(), 204);
    assert_eq!(get("proxies/Main")?["now"], *next);
    assert_eq!(get("proxies/Main")?["balance"]["mode"], "off");
    assert_eq!(get("proxies/Service%201")?["all"], json!([next]));
    assert!(
        get("connections")?["connections"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    server.write_all(b"b")?;
    let mut data = [0];
    client.read_exact(&mut data)?;
    assert_eq!(&data, b"b");
    assert_eq!(fs::read_to_string(&settings)?, initial.to_string());
    let mut changed = initial;
    changed["clash_api"] = Value::Null;
    fs::write(settings, changed.to_string())?;
    let rejected = cli(path, "reload").output()?;
    let error: Value = serde_json::from_slice(&rejected.stderr)?;
    assert_eq!(error["fields"], json!(["clash_api"]));
    Ok(())
}

#[path = "support/proxy_nodes.rs"]
mod proxy_nodes;

fn service_events(path: &Path) -> Result<Vec<Value>> {
    let db = rusqlite::Connection::open_with_flags(
        path.join("state.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut query =
        db.prepare("SELECT data FROM events WHERE kind='service_route' ORDER BY rowid")?;
    query
        .query_map([], |row| row.get::<_, String>(0))?
        .map(|row| Ok(serde_json::from_str(&row?)?))
        .collect()
}

#[test]
fn service_keeps_its_node_until_three_consecutive_http_errors() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let (main, _origin) = origin()?;
    let (_edge, link) = edge(&binary)?;
    let service = TcpListener::bind("127.0.0.1:0")?;
    service.set_nonblocking(true)?;
    let url = format!("http://{}/service", service.local_addr()?);
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let config = json!({
        "manual_links":[link], "xray_binary":binary, "http_port":port, "socks_port":null,
        "check_url":main, "control_url":main, "interval_seconds":1, "timeout_seconds":4,
        "failure_threshold":3, "routing":{"direct":["127.0.0.1/32"]},
        "services":[{"name":"Test","own_route":true,"domains":["domain:example.invalid"],
            "check_url":url,"interval_seconds":2,"allow_direct":true}]
    });
    fs::write(path.join("settings.json"), config.to_string())?;
    let _monitor = Process(cli(path, "run").stdout(Stdio::null()).spawn()?);
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let status = || -> Result<Value> {
        let state: Value = api.get("http://localhost/v1/status").send()?.json()?;
        Ok(state["services"][0].clone())
    };
    // The next request is a barrier: the previous result has been processed.
    let reply = |code: u16| -> Result<()> {
        let mut incoming = None;
        wait(|| {
            incoming = service.accept().ok();
            incoming.is_some()
        })?;
        let (mut stream, _) = incoming.unwrap();
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(WAIT))?;
        for line in BufReader::new(&stream).lines() {
            if line?.is_empty() {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 {code} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        Ok(())
    };
    reply(204)?;
    drop(launch);
    wait(|| status().is_ok_and(|s| s["available"] == true))?;
    // One failure, recovery, then a new streak. No event or direct route yet.
    for code in [500, 204, 500, 500, 500] {
        reply(code)?;
        let s = status()?;
        assert_eq!(s["available"], true);
        assert_eq!(s["direct"], false);
        assert!(service_events(path)?.is_empty());
    }
    // A failed direct probe must not take the permitted route away.
    reply(500)?;
    wait(|| status().is_ok_and(|s| s["direct"] == true && s["available"] == false))?;
    let events = service_events(path)?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["service_reason"], "direct_check_failed");
    Ok(())
}

#[test]
fn service_ports_obey_direct_permissions_across_a_main_outage() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let (url, _direct) = marked_origin("direct")?;
    let healthy = Arc::new(AtomicBool::new(true));
    let (edge_url, _proxy) =
        switchable_origin(TcpListener::bind("127.0.0.1:0")?, "proxy", healthy.clone())?;
    let (_edge, link) = edge_to(&binary, Some(&edge_url))?;
    let reserved = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let port = |i: usize| reserved[i].local_addr().unwrap().port();
    let (main, allowed, guarded) = (port(0), port(1), port(2));
    let config = json!({
        "manual_links":[link], "xray_binary":binary, "http_port":main, "socks_port":null,
        "check_url":url, "control_url":url, "internet_check_urls":[url],
        "interval_seconds":1, "timeout_seconds":1, "failure_threshold":1,
        "drain_seconds":0, "freeze_backoff_seconds":[], "allow_direct":true,
        "routing":{"direct":["127.0.0.1/32"]},
        "services":[
            {"name":"Allowed","fixed_node":"local","own_route":true,"interval_seconds":60,"check_url":url,
             "allow_direct":true,"listen":{"http_port":allowed}},
            {"name":"Guarded","own_route":true,"interval_seconds":60,"check_url":url,
             "domains":["127.0.0.1/32"],"listen":{"http_port":guarded}}
        ]
    });
    fs::write(path.join("settings.json"), config.to_string())?;
    drop(reserved);
    let _monitor = Process(cli(path, "run").stdout(Stdio::null()).spawn()?);
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let status = || {
        api.get("http://localhost/v1/status")
            .send()?
            .json::<Value>()
    };
    let via = |port: u16| -> Result<Option<String>> {
        let client = Client::builder()
            .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?)
            .timeout(Duration::from_secs(2))
            .build()?;
        Ok(client
            .get(&url)
            .send()
            .ok()
            .and_then(|reply| Some(reply.headers().get("x-edge")?.to_str().ok()?.to_owned())))
    };
    let verify_proxy = || -> Result<()> {
        wait(|| {
            status().is_ok_and(|s| {
                s["status"] == "healthy"
                    && s["main_direct"] == false
                    && s["services"][0]["available"] == true
                    && s["services"][0]["direct"] == false
                    && s["services"][1]["available"] == true
            })
        })?;
        for port in [main, allowed, guarded] {
            assert_eq!(via(port)?.as_deref(), Some("proxy"));
        }
        Ok(())
    };
    verify_proxy()?;
    drop(launch);
    healthy.store(false, Ordering::Relaxed);
    wait(|| {
        status().is_ok_and(|s| {
            s["main_direct"] == true
                && s["services"][0]["direct"] == true
                && s["services"][1]["available"] == false
        })
    })?;
    let verify_outage = || -> Result<()> {
        assert_eq!(via(allowed)?.as_deref(), Some("direct"));
        assert_eq!(via(guarded)?, None);
        // The service's IP rule must also win over direct access on the main port.
        assert_eq!(via(main)?, None);
        Ok(())
    };
    verify_outage()?;
    // Multiple main checks must not clear the service's confirmed direct route.
    let start = status()?["updated_at"].as_u64().unwrap();
    wait(|| status().is_ok_and(|s| s["updated_at"].as_u64().is_some_and(|now| now >= start + 3)))?;
    verify_outage()?;
    healthy.store(true, Ordering::Relaxed);
    verify_proxy()?;
    let events = service_events(path)?;
    for name in ["Allowed", "Guarded"] {
        let changes: Vec<_> = events.iter().filter(|e| e["service"] == name).collect();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["service_reason"], "all_nodes_down");
        assert_eq!(changes[1]["service_reason"], "node_recovered");
        assert!(changes[0]["from"].is_string());
        assert_eq!(changes[0]["from"], changes[1]["to"]);
        assert_eq!(changes[0]["service_direct"] == true, name == "Allowed");
        assert_eq!(changes[1]["service_was_direct"] == true, name == "Allowed");
    }
    Ok(())
}

#[test]
fn a_live_main_port_falls_back_only_with_internet_and_keeps_direct_streams() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let launch = LAUNCH.lock().unwrap();
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let online = Arc::new(AtomicBool::new(true));
    let healthy = Arc::new(AtomicBool::new(true));
    let (url, _direct) =
        switchable_origin(TcpListener::bind("127.0.0.1:0")?, "direct", online.clone())?;
    let (edge_url, _proxy) =
        switchable_origin(TcpListener::bind("127.0.0.1:0")?, "proxy", healthy.clone())?;
    let (_edge, link) = edge_to(&binary, Some(&edge_url))?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    // The destination port rule wins over direct. The address exception
    // permits our loopback fixture through the outbound's private IP guard.
    let settings = json!({
        "manual_links":[link], "xray_binary":binary, "http_port":port, "socks_port":null,
        "check_url":url, "control_url":url, "internet_check_urls":[url],
        "interval_seconds":1, "timeout_seconds":1, "failure_threshold":1,
        "drain_seconds":0, "freeze_backoff_seconds":[], "allow_direct":true,
        "routing":{"direct":["127.0.0.1/32"],"proxy":["port:1-65535"]}
    });
    fs::write(path.join("settings.json"), settings.to_string())?;
    let _monitor = Process(cli(path, "run").stdout(Stdio::null()).spawn()?);
    let api = Client::builder()
        .no_proxy()
        .unix_socket(path.join("api.sock"))
        .timeout(WAIT)
        .build()?;
    let route = |direct: bool, internet: Value| {
        wait(|| {
            api.get("http://localhost/v1/status")
                .send()
                .and_then(|r| r.json::<Value>())
                .is_ok_and(|s| {
                    s["main_direct"] == direct
                        && s["internet"] == internet
                        && (s["status"] == "healthy" || s["status"] == "outage")
                })
        })
    };
    let front = Client::builder()
        .proxy(Proxy::all(format!("http://127.0.0.1:{port}"))?)
        .timeout(Duration::from_secs(2))
        .build()?;
    route(false, Value::Null)?;
    drop(launch);
    assert_eq!(front.get(&url).send()?.headers()["X-Edge"], "proxy");
    healthy.store(false, Ordering::Relaxed);
    route(true, json!(true))?;
    assert_eq!(front.get(&url).send()?.headers()["X-Edge"], "direct");
    let (mut client, mut peer) = tunnel(port)?;
    healthy.store(true, Ordering::Relaxed);
    route(false, Value::Null)?;
    assert_eq!(front.get(&url).send()?.headers()["X-Edge"], "proxy");
    client.write_all(b"b")?;
    let mut buf = [0];
    peer.read_exact(&mut buf)?;
    assert_eq!(buf, *b"b");
    healthy.store(false, Ordering::Relaxed);
    route(true, json!(true))?;
    online.store(false, Ordering::Relaxed);
    route(false, json!(false))?;
    assert!(front.get(&url).send().is_err());
    Ok(())
}
