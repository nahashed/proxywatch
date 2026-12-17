use super::*;
use crate::{routing::Service, subscription::Metadata};

fn config(path: &Path, listen: String) -> Settings {
    Settings {
        api: Config {
            listen: None,
            token_file: None,
        },
        clash_api: Some(clash::Config {
            listen,
            secret_file: path.display().to_string(),
        }),
        ..Default::default()
    }
}

#[test]
fn clash_is_opt_in_and_always_requires_a_private_secret_and_distinct_port() -> Result<()> {
    assert!(Settings::default().clash_api.is_none());
    assert!(
        serde_json::from_value::<Settings>(json!({"clash_api":{"listen":"127.0.0.1:9090"}}))
            .is_err()
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("secret");
    let mut settings = config(&path, "127.0.0.1:9090".into());
    assert!(validate(&settings).is_err());
    fs::write(&path, "test-canary")?;
    fs::set_permissions(&path, Permissions::from_mode(0o644))?;
    assert!(validate(&settings).is_err());
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    validate(&settings)?;
    for bad in [
        "localhost:9090",
        "127.0.0.1:0",
        "127.0.0.1:10809",
        "[::]:10808",
    ] {
        settings.clash_api.as_mut().unwrap().listen = bad.into();
        assert!(validate(&settings).is_err());
    }
    settings.clash_api.as_mut().unwrap().listen = "0.0.0.0:9090".into();
    validate(&settings)?;
    settings.metrics_listen = Some("127.0.0.1:9090".into());
    assert!(validate(&settings).is_err());
    settings.metrics_listen = None;
    settings.services.push(Service {
        own_route: true,
        listen: Some(crate::routing::ServiceListen {
            http_port: Some(9090),
            socks_port: None,
        }),
        ..Default::default()
    });
    assert!(validate(&settings).is_err());
    settings.services.clear();
    for bad in ["", "canary\nsecond", "canary canary"] {
        fs::write(&path, bad)?;
        assert!(
            !validate(&settings)
                .unwrap_err()
                .to_string()
                .contains("canary")
        );
    }
    fs::write(&path, "test-canary")?;
    let link = dir.path().join("link");
    symlink(&path, &link)?;
    assert!(validate(&config(&link, address()?)).is_err());
    Ok(())
}

const AUTH: &str = "Authorization: Bearer test-canary\r\n";
const WS: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

fn launch(dir: &Path) -> Result<(Server, Settings, String, mpsc::Receiver<()>)> {
    let path = dir.join("secret");
    fs::write(&path, "test-canary\n")?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let paths = Paths::resolve(Some(dir.to_owned()))?;
    let (wake, rx) = mpsc::sync_channel(1);
    let mut retries = 3;
    loop {
        let address = address()?;
        let settings = config(&path, address.clone());
        match Server::start(&paths, &settings, wake.clone()) {
            Ok(server) => return Ok((server, settings, address, rx)),
            Err(e)
                if retries > 0
                    && e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                retries -= 1
            }
            Err(e) => return Err(e),
        }
    }
}

fn read(address: &str, path: &str) -> Result<Value> {
    let reply = tcp(address, path, AUTH)?;
    assert!(reply.starts_with("HTTP/1.1 200") && !reply.contains("canary"));
    Ok(serde_json::from_str(
        reply.split_once("\r\n\r\n").unwrap().1,
    )?)
}

#[test]
fn clash_bearer_and_websocket_query_auth_have_disjoint_scopes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (server, settings, address, _) = launch(dir.path())?;
    server.update(&settings, &state(), &[]);
    let options = send(
        TcpStream::connect(&address)?,
        "OPTIONS /proxies/Main HTTP/1.1\r\nHost: localhost\r\nOrigin: https://example.invalid\r\nAccess-Control-Request-Method: PUT\r\n\r\n",
    )?;
    assert!(options.starts_with("HTTP/1.1 204"));
    assert!(
        options
            .to_lowercase()
            .contains("access-control-allow-origin: *")
    );
    for (path, auth) in [
        ("/proxies", ""),
        ("/version?token=test-canary", ""),
        ("/traffic?token=test-canary", ""),
        ("/traffic?token=wrong", WS),
        ("/traffic?token=test-canary&token=wrong", WS),
        ("/v1/status?token=test-canary", WS),
    ] {
        let reply = tcp(&address, path, auth)?;
        assert!(reply.starts_with("HTTP/1.1 401") && !reply.contains("canary"));
    }
    for path in ["/v1/status", "/metrics"] {
        assert!(tcp(&address, path, AUTH)?.starts_with("HTTP/1.1 404"));
    }
    assert!(read(&address, "/version")?["meta"] == true);
    for path in ["/traffic", "/connections", "/logs", "/memory"] {
        let mut socket = TcpStream::connect(&address)?;
        socket.set_read_timeout(Some(LIMIT))?;
        write!(
            socket,
            "GET {path}?token=test%2Dcanary HTTP/1.1\r\nHost: localhost\r\n{WS}\r\n"
        )?;
        let mut reader = BufReader::new(socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut headers)? > 0);
        }
        assert!(headers.starts_with("HTTP/1.1 101"));
        assert!(headers.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        let mut frame = [0; 2];
        reader.read_exact(&mut frame)?;
        assert_eq!(frame[0], 0x81);
        let mut bytes = vec![0; frame[1] as usize];
        reader.read_exact(&mut bytes)?;
        let sample: Value = serde_json::from_slice(&bytes)?;
        assert!(!sample.to_string().contains("canary"));
        match path {
            "/traffic" => assert_eq!(sample["upTotal"], 8),
            "/connections" => assert_eq!(sample["connections"], json!([])),
            "/memory" => assert!(sample["inuse"].is_number()),
            "/logs" => assert_eq!(sample["payload"], "Proxywatch paused"),
            _ => unreachable!(),
        }
        reader.get_mut().write_all(&[0x89, 129, 1, 2, 3, 4, 65])?;
        let mut pong = [0; 3];
        reader.read_exact(&mut pong)?;
        assert_eq!(pong, [0x8a, 1, 64]);
    }
    Ok(())
}

#[test]
fn clash_redacts_inventory_and_dispatches_service_selection_with_keep() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (server, mut settings, address, wake) = launch(dir.path())?;
    settings.subscription_url = "https://example.invalid/canary".into();
    settings.services = vec![
        Service {
            name: "canary-service".into(),
            domains: vec!["domain:canary.invalid".into(), "192.0.2.0/24".into()],
            own_route: true,
            ..Default::default()
        },
        Service {
            name: "canary-check".into(),
            ..Default::default()
        },
    ];
    settings.excluded_nodes = vec!["excluded".into()];
    let mut state = state();
    state.subscription = Some(Metadata {
        title: Some("canary".into()),
        used_bytes: Some(22),
        total_bytes: Some(77),
        expire_at: Some(88),
        ..Default::default()
    });
    state.nodes.get_mut("Belgium").unwrap().checked_at = 10;
    let mut nodes = ["Belgium", "canary-node", "excluded"].map(|name| Node {
        name: name.into(),
        outbound: json!({"protocol":"vless","settings":"canary"}),
    });
    server.update(&settings, &state, &nodes);
    assert_eq!(read(&address, "/configs")?["mode"], "rule");
    assert_eq!(
        read(&address, "/proxies/Node%201")?["history"][0]["delay"],
        23
    );
    assert_eq!(
        read(&address, "/proxies")?["proxies"]["Main"]["all"],
        json!(["Node 1", "Node 2"])
    );
    assert_eq!(
        read(&address, "/group")?["proxies"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(read(&address, "/group/Service%202")?["type"], "Fallback");
    assert_eq!(
        read(&address, "/providers/proxies")?["providers"]["Proxywatch"]["subscriptionInfo"]["Download"],
        22
    );
    let rules = read(&address, "/rules")?;
    assert_eq!(rules["rules"][0]["proxy"], "Service 1");
    assert_eq!(rules["rules"][1]["type"], "IPCIDR");
    assert_eq!(rules["rules"][1]["payload"], "[redacted]");
    assert_eq!(read(&address, "/connections")?["downloadTotal"], 12);
    let removed = State::default();
    server.update(&settings, &removed, &nodes);
    assert_eq!(read(&address, "/connections")?["downloadTotal"], 12);
    nodes.swap(0, 1);
    server.update(&settings, &state, &nodes);
    assert_eq!(read(&address, "/connections")?["downloadTotal"], 12);
    let socket = TcpStream::connect(&address)?;
    socket.set_read_timeout(Some(LIMIT))?;
    let pending = thread::spawn(move || {
        send(
            socket,
            &format!(
                "PUT /proxies/Service%201 HTTP/1.1\r\nHost: localhost\r\n{AUTH}Content-Length: 17\r\n\r\n{{\"name\":\"Node 2\"}}"
            ),
        )
    });
    wake.recv_timeout(LIMIT)?;
    let command = server.try_command().unwrap();
    assert_eq!(command.path, "/v1/services/canary-service/route");
    assert_eq!(
        command.body,
        json!({"node":"canary-node","sessions":"keep","persist":false})
    );
    command.reply.send((202, json!({"accepted":true}))).unwrap();
    settings.services[0].fixed_node = Some("canary-node".into());
    state.services.insert(
        "canary-service".into(),
        ServiceState {
            active: Some("canary-node".into()),
            available: true,
            ..Default::default()
        },
    );
    server.update(&settings, &state, &nodes);
    assert!(pending.join().unwrap()?.starts_with("HTTP/1.1 204"));
    assert_eq!(read(&address, "/group/Service%201")?["now"], "Node 2");
    Ok(())
}

#[test]
fn clash_limits_each_selector_to_compatible_filters_and_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (server, mut settings, address, _) = launch(dir.path())?;
    settings.node_filter.include = vec!["shared*".into(), "main".into()];
    settings.services = vec![Service {
        name: "canary".into(),
        own_route: true,
        listen: Some(crate::routing::ServiceListen {
            http_port: None,
            socks_port: Some(19074),
        }),
        node_filter: crate::node_filter::NodeFilter {
            include: vec!["shared*".into(), "only".into()],
            exclude: vec![],
        },
        ..Default::default()
    }];
    let nodes = ["shared1", "shared2", "main", "only", "hidden"].map(|name| Node {
        name: name.into(),
        outbound: json!({"protocol":"vless"}),
    });
    let state = State::default();
    server.update(&settings, &state, &nodes);
    assert_eq!(
        read(&address, "/proxies/Main")?["all"],
        json!(["Node 1", "Node 2"])
    );
    assert_eq!(
        read(&address, "/proxies/Service%201")?["all"],
        json!(["Node 1", "Node 2", "Node 4"])
    );
    assert_eq!(
        read(&address, "/providers/proxies")?["providers"]["Proxywatch"]["proxies"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(read(&address, "/rules")?["rules"][0]["type"], "InPort");
    settings.services[0].fixed_node = Some("shared2".into());
    server.update(&settings, &state, &nodes);
    assert_eq!(read(&address, "/proxies/Main")?["all"], json!(["Node 2"]));
    Ok(())
}

#[test]
fn clash_hides_proxy_credentials_and_respects_the_inventory_filter() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (server, mut settings, address, _) = launch(dir.path())?;
    settings.udp = true;
    settings.manual_links = vec![
        "socks5://fixture:canary@127.0.0.1:50001#canary-a".into(),
        "http://fixture:canary@127.0.0.1:50002#canary-b".into(),
        "http://fixture:canary@127.0.0.1:50003#canary-hidden".into(),
    ];
    settings.node_filter.exclude = vec!["*-hidden".into()];
    let mut nodes = crate::subscription::manual_nodes(&settings)?;
    nodes.push(Node {
        name: "canary-wg".into(),
        outbound: json!({"protocol":"wireguard","settings":{"secretKey":"canary","peers":[{"endpoint":"canary","preSharedKey":"canary"}]}})
    });
    server.update(&settings, &State::default(), &nodes);
    let provider = read(&address, "/providers/proxies")?;
    let entries = provider["providers"]["Proxywatch"]["proxies"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[2]["type"], "WireGuard");
    assert_eq!(entries[0]["type"], "Socks5");
    assert_eq!(entries[0]["udp"], true);
    assert_eq!(entries[1]["type"], "Http");
    assert_eq!(entries[1]["udp"], false);
    assert!(!provider.to_string().contains("127.0.0.1"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn clash_reports_an_interface_node_without_the_device_name() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (server, mut settings, address, _) = launch(dir.path())?;
    settings
        .manual_links
        .push("interface://canary0#canary-vpn".into());
    let nodes = crate::subscription::manual_nodes(&settings)?;
    server.update(&settings, &State::default(), &nodes);
    let proxies = read(&address, "/proxies")?;
    assert_eq!(proxies["proxies"]["Node 1"]["type"], "Interface");
    assert_eq!(proxies["proxies"]["Main"]["all"], json!(["Node 1"]));
    Ok(())
}
