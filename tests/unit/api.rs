use super::*;
use crate::storage::{NodeHealth, ProxyAuth, ServiceState};
use serde_json::json;
use std::{
    fs::{self, Permissions},
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::symlink,
        net::{UnixListener, UnixStream},
    },
    thread,
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(5);

fn send(mut socket: impl Write + Read, raw: &str) -> Result<String> {
    socket.write_all(raw.as_bytes())?;
    let mut result = String::new();
    socket.read_to_string(&mut result)?;
    Ok(result)
}

fn unix(path: &Path) -> Result<UnixStream> {
    let socket = UnixStream::connect(path)?;
    socket.set_read_timeout(Some(LIMIT))?;
    Ok(socket)
}

fn get(path: &Path, route: &str) -> Result<Value> {
    let raw = send(
        unix(path)?,
        &format!("GET {route} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )?;
    assert!(raw.starts_with("HTTP/1.1 200"));
    let (_, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(!body.contains("canary"));
    let value: Value = serde_json::from_str(body)?;
    assert_eq!(value["schema_version"], 1);
    Ok(value)
}

fn state() -> State {
    let mut state = State {
        active: Some("Belgium".into()),
        status: "healthy".into(),
        paused: true,
        telegram_control: crate::storage::TelegramControl::Conflict,
        subscription_notices: vec!["https://example.org/canary".into()],
        ..Default::default()
    };
    state.nodes.insert(
        "Belgium".into(),
        NodeHealth {
            latency_ms: Some(23),
            available: Some(true),
            upload_bytes: Some(8),
            download_bytes: Some(12),
            ..Default::default()
        },
    );
    state
        .diagnostics
        .insert("https://example.org/canary".into(), true);
    state.services.insert(
        "SecretService".into(),
        ServiceState {
            active: state.active.clone(),
            available: true,
            ..Default::default()
        },
    );
    state
}

#[test]
fn unix_api_serves_safe_snapshots_and_closes_cleanly() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let path = root.path().join("api.sock");
    drop(UnixListener::bind(&path)?);
    let settings = Settings {
        proxy_auth: Some(ProxyAuth {
            username: "canary".into(),
            password: "canary".into(),
        }),
        ..Default::default()
    };
    let server = Server::start(&paths, &settings, mpsc::sync_channel(1).0)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let endpoints = get(&path, "/v1/endpoints")?;
    assert_eq!(endpoints["endpoints"][0]["auth_required"], true);
    let mut state = state();
    state.skipped = crate::subscription::parse(
        b"proxies: [{name: canary, type: trojan, server: node.test, port: 443, password: canary, skip-cert-verify: true}]",
    )?.skipped;
    let service = state.services.get_mut("SecretService").unwrap();
    service.active = None;
    service.direct_bypass = true;
    state.endpoints = vec![
        json!({"protocol":"http","address":"127.0.0.1","port":4567,"auth_required":true,"temporary":true,"until":100,"password":"canary"}),
    ];
    server.update(
        &settings,
        &state,
        &[Node {
            name: "Belgium".into(),
            outbound: json!({"password":"canary"}),
        }],
    );
    assert_eq!(
        get(&path, "/v1/endpoints")?["endpoints"][0]["temporary"],
        true
    );
    let result = get(&path, "/v1/status")?;
    assert_eq!(result["paused"], true);
    assert_eq!(result["telegram_control"], "conflict");
    assert_eq!(result["services"][0]["direct_bypass"], true);
    assert_eq!(result["services"][0]["direct"], false);
    assert!(!result.to_string().contains("SecretService"));
    assert_eq!(result["active"], "Belgium");
    let result = get(&path, "/v1/nodes")?;
    let reason = result["skipped"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("skip-cert-verify") && reason.contains("/json"));
    assert_eq!(result["nodes"][0]["latency_ms"], 23);
    assert!(
        result["nodes"][0]["tag"]
            .as_str()
            .unwrap()
            .starts_with("node-")
    );
    drop(server);
    assert!(!path.exists());
    Ok(())
}

#[test]
fn commands_are_bounded_decoded_and_replied_to() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let path = root.path().join("api.sock");
    let (wake, reader) = mpsc::sync_channel(1);
    let server = Server::start(&paths, &Settings::default(), wake)?;
    let socket = unix(&path)?;
    let request = thread::spawn(move || {
        send(
            socket,
            "POST /v1/services/%D0%A2%20X/route HTTP/1.1\r\nHost: localhost\r\nContent-Length: 15\r\n\r\n{\"node\":\"auto\"}",
        )
    });
    reader.recv_timeout(LIMIT)?;
    let command = server.try_command().unwrap();
    assert_eq!(command.path, "/v1/services/Т X/route");
    assert_eq!(command.body["node"], "auto");
    command.reply.send((200, json!({"applied":true}))).unwrap();
    assert!(request.join().unwrap()?.contains("\"applied\":true"));
    let bad = send(
        unix(&path)?,
        "POST /v1/route HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\ncanary",
    )?;
    assert!(bad.starts_with("HTTP/1.1 400") && !bad.contains("canary"));
    let large = send(
        unix(&path)?,
        &format!(
            "POST /v1/check HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17000\r\n\r\n{}",
            "x".repeat(17000)
        ),
    )?;
    assert!(large.starts_with("HTTP/1.1 413"));
    assert!(server.try_command().is_none());
    Ok(())
}

#[test]
fn server_streams_events_without_waiting_for_disconnect() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let path = root.path().join("api.sock");
    let server = Server::start(&paths, &Settings::default(), mpsc::sync_channel(1).0)?;
    let mut socket = unix(&path)?;
    socket.write_all(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let mut lines = BufReader::new(socket).lines();
    while !lines.next().unwrap()?.starts_with(": connected") {}
    server.emit(&json!({"type":"node.up"}));
    assert!(lines.any(|line| line.is_ok_and(|line| line == "data: {\"type\":\"node.up\"}")));
    drop(server);
    assert!(!path.exists());
    Ok(())
}

fn address() -> Result<String> {
    Ok(TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .to_string())
}

fn tcp(address: &str, path: &str, header: &str) -> Result<String> {
    let socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(LIMIT))?;
    send(
        socket,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{header}\r\n"),
    )
}

#[test]
fn tcp_auth_and_metrics_are_isolated() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let token = root.path().join("token");
    fs::write(&token, "canary-local-token\n")?;
    fs::set_permissions(&token, Permissions::from_mode(0o600))?;
    // The server binds after our temporary listeners close. Other parallel
    // tests can take either address in that gap. Retry only this bind race.
    let mut retries = 3;
    let (api, metrics, server) = loop {
        let first = TcpListener::bind(("127.0.0.1", 0))?;
        let api = first.local_addr()?.to_string();
        let metrics = address()?;
        drop(first);
        let settings = Settings {
            api: Config {
                listen: Some(api.clone()),
                token_file: Some(token.display().to_string()),
            },
            metrics_listen: Some(metrics.clone()),
            ..Default::default()
        };
        match Server::start(&paths, &settings, mpsc::sync_channel(1).0) {
            Ok(server) => break (api, metrics, server),
            Err(error)
                if retries > 0
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                retries -= 1
            }
            Err(error) => return Err(error),
        }
    };
    server.update(&Settings::default(), &state(), &[]);
    for header in [
        "",
        "Authorization: Bearer wrong\r\n",
        "Authorization: Bearer canary-local-token\r\nAuthorization: Bearer wrong\r\n",
    ] {
        let response = tcp(&api, "/v1/status", header)?;
        assert!(response.starts_with("HTTP/1.1 401") && !response.contains("canary"));
    }
    let header = "Authorization: Bearer canary-local-token\r\n";
    assert!(tcp(&api, "/v1/status", header)?.starts_with("HTTP/1.1 200"));
    assert!(tcp(&api, "/metrics", header)?.starts_with("HTTP/1.1 404"));
    assert!(tcp(&metrics, "/v1/status", "")?.starts_with("HTTP/1.1 404"));
    let mut outage = state();
    let node = outage.nodes.get_mut("Belgium").unwrap();
    node.failure_stage = Some(crate::storage::FailureStage::Handshake);
    server.update(&Settings::default(), &outage, &[]);
    let result = tcp(&metrics, "/metrics", "")?;
    assert!(result.contains(r#"proxywatch_node_failure_stage{node="1",stage="handshake"} 1"#));
    assert!(result.contains(r#"proxywatch_node_failure_stage{node="1",stage="volume"} 0"#));
    server.update(&Settings::default(), &state(), &[]);
    let result = tcp(&metrics, "/metrics", "")?;
    assert!(result.contains(r#"proxywatch_node_failure_stage{node="1",stage="handshake"} 0"#));
    assert!(result.contains("proxywatch_node_latency_ms{node=\"1\"} 23"));
    assert!(result.contains("proxywatch_service_up{service=\"1\",node=\"1\"} 1"));
    for secret in ["canary", "Belgium", "SecretService", "https://"] {
        assert!(!result.contains(secret));
    }
    Ok(())
}

#[test]
fn tokens_require_a_regular_private_file_and_local_addresses() -> Result<()> {
    let root = tempfile::tempdir()?;
    let token = root.path().join("token");
    let mut settings = Settings::default();
    settings.api.listen = Some(address()?);
    assert!(validate(&settings).is_err());
    fs::write(&token, "canary")?;
    fs::set_permissions(&token, Permissions::from_mode(0o644))?;
    settings.api.token_file = Some(token.display().to_string());
    assert!(validate(&settings).is_err());
    fs::set_permissions(&token, Permissions::from_mode(0o600))?;
    validate(&settings)?;
    let api_port = loopback(settings.api.listen.as_deref().unwrap())?.port();
    settings.services.push(crate::routing::Service {
        listen: Some(crate::routing::ServiceListen {
            http_port: Some(api_port),
            socks_port: None,
        }),
        ..Default::default()
    });
    assert!(validate(&settings).is_err());
    settings.services.clear();
    for addr in [
        "0.0.0.0:9020",
        "127.0.0.2:9001",
        "127.0.0.1:0",
        "127.0.0.1:10808",
        "[::1]:9080",
    ] {
        settings.metrics_listen = Some(addr.into());
        assert!(validate(&settings).is_err());
    }
    settings.metrics_listen = settings.api.listen.clone();
    assert!(validate(&settings).is_err());
    settings.metrics_listen = None;
    let link = root.path().join("symlink");
    symlink(&token, &link)?;
    settings.api.token_file = Some(link.display().to_string());
    assert!(validate(&settings).is_err());
    Ok(())
}

#[test]
fn unavailable_socket_does_not_break_proxy_or_unlink_unrelated_files() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("api.sock");
    let settings = Settings::default();
    fs::write(&path, b"canary")?;
    for dir in [root.path().to_owned(), root.path().join("x".repeat(120))] {
        let paths = Paths::resolve(Some(dir))?;
        let server = Server::start(&paths, &settings, mpsc::sync_channel(1).0)?;
        assert!(server.worker.is_none());
    }
    assert_eq!(fs::read(&path)?, b"canary");
    Ok(())
}

#[test]
fn reload_uses_the_live_endpoint_and_rejects_inline_changes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let _lock = paths.lock()?;
    let (wake, reader) = mpsc::sync_channel(1);
    let server = Server::start(&paths, &Settings::default(), wake)?;
    let path = root.path().join("api.sock");
    let invalid = send(
        unix(&path)?,
        "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\n\r\n{\"canary\":1}",
    )?;
    assert!(invalid.starts_with("HTTP/1.1 400") && !invalid.contains("canary"));
    assert!(server.try_command().is_none());

    // The TUI uses the same endpoint without emitting CLI JSON.
    thread::scope(|scope| -> Result<()> {
        let request = scope.spawn(|| client::reload_saved(&paths));
        reader.recv_timeout(LIMIT)?;
        let command = server.try_command().unwrap();
        assert_eq!(command.path, "/v1/reload");
        assert_eq!(command.body, json!({}));
        command.reply.send((200, json!({"reloaded":true}))).unwrap();
        request.join().unwrap()
    })?;

    fs::write(root.path().join("settings.json"), b"{invalid canary")?;
    let request = thread::spawn(move || client::reload(&paths));
    reader.recv_timeout(LIMIT)?;
    let command = server.try_command().unwrap();
    assert_eq!(command.path, "/v1/reload");
    assert_eq!(command.body, json!({}));
    command
        .reply
        .send((
            409,
            json!({
                "error":"restart_required","fields":["http_port"],"unexpected":"canary"
            }),
        ))
        .unwrap();
    let error = request.join().unwrap().unwrap_err();
    assert!(error.is::<client::RestartRequired>());
    assert_eq!(
        serde_json::from_str::<Value>(&error.to_string())?,
        json!({"error":"restart_required","fields":["http_port"]})
    );
    Ok(())
}

#[test]
fn reload_endpoint_is_private_and_only_valid_during_this_run() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let config = Config {
        listen: Some(address()?),
        token_file: Some("/example/token".into()),
    };
    let (file, path) = config.publish(&paths)?;
    assert!(Config::running(&paths).is_err());
    let _lock = paths.lock()?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(Config::running(&paths)? == config);
    fs::set_permissions(&path, Permissions::from_mode(0o644))?;
    assert!(Config::running(&paths).is_err());
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    drop(file);
    assert!(Config::running(&paths).is_err());
    Ok(())
}

#[path = "clash.rs"]
mod clash_tests;

#[test]
fn guard_transitions_reach_status_even_while_the_monitor_is_blocked() -> Result<()> {
    use crate::intercept::{Reason, Status};
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let _lock = paths.lock()?;
    let mut saved = state();
    saved.intercept = Status::Active;
    paths.save_state(&mut saved)?;
    let settings = Settings::default();
    let server = Server::start(&paths, &settings, mpsc::sync_channel(1).0)?;
    let socket = paths.directory().join("api.sock");
    server.update(&settings, &saved, &[]);
    let publish = server.intercept_reporter();
    let suspended = Status::Suspended {
        reason: Reason::Xray,
    };
    publish(suspended, None);
    // A stale monitor write after rule removal must not resurrect the gateway.
    server.update(&settings, &saved, &[]);
    assert_eq!(get(&socket, "/v1/status")?["intercept"], json!(suspended));
    let mut cli = Vec::new();
    crate::automation::status(&paths, Some(&mut cli))?;
    assert_eq!(
        serde_json::from_slice::<Value>(&cli)?["intercept"],
        json!(suspended)
    );
    let mut tui = paths.read_snapshot()?;
    crate::automation::refresh_checks(&paths, &mut tui);
    assert_eq!(tui.intercept, suspended);
    let checks = json!({
        "checked_at": 200,
        "budget_ms": 1500,
        "consecutive_failures": 1,
        "dns": {"result":"timeout","elapsed_ms":1500},
        "dns_tcp": {"result":"ok","elapsed_ms":1},
        "relay": crate::intercept::RelayStats {
            peak_active: 64,
            overflows: 3,
            ..Default::default()
        },
        "http": null
    });
    publish(
        Status::Suspended {
            reason: Reason::Dns,
        },
        Some(serde_json::from_value(checks.clone())?),
    );
    let mut cli = Vec::new();
    crate::automation::status(&paths, Some(&mut cli))?;
    assert_eq!(
        serde_json::from_slice::<Value>(&cli)?["intercept"],
        json!({"state":"suspended","reason":"dns","checks":checks})
    );
    // Recovery is visible before the monitor can commit another snapshot.
    server.update(&settings, &tui, &[]);
    publish(Status::Active, None);
    assert_eq!(
        get(&socket, "/v1/status")?["intercept"],
        json!(Status::Active)
    );
    assert_eq!(paths.read_snapshot()?.intercept, Status::Active);
    publish(Status::Disabled, None);
    assert_eq!(
        get(&socket, "/v1/status")?["intercept"],
        json!(Status::Disabled)
    );
    Ok(())
}

#[test]
fn intercept_status_uses_live_checks_without_rewriting_the_snapshot() -> Result<()> {
    use crate::intercept::{Reason, Status};
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let _lock = paths.lock()?;
    let mut state = State {
        status: "healthy".into(),
        intercept: Status::Active,
        ..State::default()
    };
    paths.save_state(&mut state)?;
    let settings = Settings::default();
    let server = Server::start(&paths, &settings, mpsc::sync_channel(1).0)?;
    let checks = json!({
        "checked_at": 100,
        "budget_ms": 1500,
        "consecutive_failures": 2,
        "dns": {"result": "timeout", "elapsed_ms": 1501},
        "http": null
    });
    state.intercept = Status::Suspended {
        reason: Reason::Dns,
    };
    state.intercept_checks = Some(serde_json::from_value(checks.clone())?);
    server.update(&settings, &state, &[]);
    let mut output = Vec::new();
    crate::automation::status(&paths, Some(&mut output))?;
    let report: Value = serde_json::from_slice(&output)?;
    assert_eq!(
        report["intercept"],
        json!({"state":"suspended","reason":"dns","checks":checks})
    );
    assert!(paths.read_snapshot()?.intercept_checks.is_none());
    assert_eq!(
        crate::automation::summary(&state, true, false)["intercept"],
        json!({"state":"disabled"})
    );

    let event = crate::storage::Event {
        kind: "intercept.dns".into(),
        intercept_checks: state.intercept_checks,
        active: Some("private-canary".into()),
        ..Default::default()
    };
    let events = crate::webhooks::from_history(&settings, &event);
    assert_eq!(events[0]["data"], json!({"checks":checks}));
    for (language, label) in [
        (crate::i18n::Language::En, "timeout"),
        (crate::i18n::Language::Ru, "тайм-аут"),
    ] {
        let settings = Settings {
            language,
            ..Default::default()
        };
        let message = crate::notifications::Alert::from_event(&settings, &event, false)?.text();
        assert!(message.contains(label) && message.contains("1501") && message.contains("HTTP"));
        assert!(!message.contains("private-canary"));
    }
    Ok(())
}
