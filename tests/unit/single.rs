use super::*;
use crate::{relay::Relay, storage::ProxyAuth};
use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    path::Path,
};

#[path = "balance.rs"]
mod balance_tests;

const LOCAL: &str = "127.0.0.1";
const UUID: &str = "f3d31fdb-ca94-454d-bc34-246680795e2a";
const TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn slow_gateway_startup_does_not_extend_network_probes() {
    let mut settings = Settings {
        timeout_seconds: 8,
        ..Settings::default()
    };
    assert_eq!(startup_timeout(&settings), Duration::from_secs(8));
    settings.intercept = Some(serde_json::from_value(json!({"interface":"lan0"})).unwrap());
    assert_eq!(startup_timeout(&settings), Duration::from_secs(35));
    assert_eq!(settings.timeout_seconds, 8);
    settings.timeout_seconds = 60;
    assert_eq!(startup_timeout(&settings), Duration::from_secs(60));
    settings.timeout_seconds = 8;
    settings.intercept.as_mut().unwrap().scope = crate::intercept::Scope::All;
    assert_eq!(startup_timeout(&settings), Duration::from_secs(8));
}

fn node(name: &str, port: u16) -> Node {
    Node {
        name: name.to_owned(),
        outbound: json!({
            "protocol":"vless","streamSettings":{"network":"raw","security":"none"},
            "settings":{"vnext":[{"address":LOCAL,"port":port,"users":[{"id":UUID,"encryption":"none"}]}]}
        }),
    }
}

#[test]
fn stable_tags_deduplicate_aliases_and_ignore_key_order() -> Result<()> {
    let first = node("A", 4567);
    let mut renamed = first.clone();
    renamed.name = "alias".into();
    renamed.outbound.sort_all_objects();
    let tag = identity(&first)?.0;
    assert_eq!(tag.len(), 13);
    assert!(tag.starts_with("node-"));
    assert_eq!(identity(&renamed)?.0, tag);
    let other = node("B", 4568);
    assert_ne!(identity(&other)?.0, tag);
    let settings = Settings::default();
    let mut plan = Plan::prepare(&settings, &[first, renamed, other], &Registry::new())?;
    assert_eq!(plan.registry.len(), 2);
    assert_eq!(plan.registry[&tag].names, ["A", "alias"]);
    let (_, config) = plan.configure(&settings, "/unused")?;
    assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
    assert_eq!(
        config["routing"]["balancers"][0]["selector"],
        json!(["block"])
    );
    assert_ne!(
        config["inbounds"][0]["settings"]["accounts"],
        config["inbounds"][1]["settings"]["accounts"]
    );
    assert!(
        plan.registry
            .values()
            .all(|probe| probe.address.ip().is_loopback())
    );
    Ok(())
}

#[test]
fn long_data_paths_use_a_short_private_directory() -> Result<()> {
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().join("a".repeat(110))))?;
    let api = Api::new(&paths, "xray")?;
    let socket = Path::new(&api.socket);
    assert!(api.socket.len() < 104);
    assert!(!socket.starts_with(paths.directory()));
    let dir = socket.parent().unwrap().to_owned();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    drop(api);
    assert!(!dir.exists());
    Ok(())
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect(address: SocketAddr) -> Result<TcpStream> {
    let socket = TcpStream::connect_timeout(&address, TIMEOUT)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    Ok(socket)
}

fn accept(listener: &TcpListener) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(err)
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                    && start.elapsed() < TIMEOUT =>
            {
                thread::sleep(Duration::from_millis(10))
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn read<const N: usize>(stream: &mut TcpStream) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn headers(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        assert!(response.len() < 4096);
        response.extend_from_slice(&read::<1>(stream)?);
    }
    Ok(response)
}

fn tunnel(front: SocketAddr, listener: &TcpListener) -> Result<(TcpStream, TcpStream)> {
    tunnel_to(front, "127.0.0.1:1", listener)
}

fn request(front: SocketAddr, destination: &str) -> Result<TcpStream> {
    let mut client = connect(front)?;
    write!(
        client,
        "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\nProxy-Authorization: Basic YTpi\r\n\r\n"
    )?;
    assert!(headers(&mut client)?.starts_with(b"HTTP/1.1 200"));
    client.write_all(b"x")?;
    Ok(client)
}

fn tunnel_to(
    front: SocketAddr,
    destination: &str,
    listener: &TcpListener,
) -> Result<(TcpStream, TcpStream)> {
    let mut client = request(front, destination)?;
    let mut server = accept(listener)?;
    assert_eq!(read::<1>(&mut server)?, *b"x");
    server.write_all(b"y")?;
    assert_eq!(read::<1>(&mut client)?, *b"y");
    Ok((client, server))
}

fn probe(engine: &Single, node: &Node, listener: &TcpListener) -> Result<()> {
    let client = engine.client(node).unwrap();
    let request = thread::spawn(move || {
        client
            .get("http://127.0.0.1:1/")
            .timeout(TIMEOUT)
            .send()?
            .text()
    });
    let mut origin = accept(listener)?;
    assert!(headers(&mut origin)?.starts_with(b"GET "));
    origin.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\necho")?;
    assert_eq!(request.join().unwrap()?, "echo");
    Ok(())
}

fn receive(socket: &UdpSocket, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
    let start = Instant::now();
    loop {
        match socket.recv_from(buf) {
            Err(err) if err.kind() == ErrorKind::Interrupted && start.elapsed() < TIMEOUT => {
                continue;
            }
            other => return Ok(other?),
        }
    }
}

fn check_udp(front: SocketAddr, origin: &UdpSocket) -> Result<()> {
    let mut control = connect(front)?;
    control.write_all(&[5, 1, 2])?;
    assert_eq!(read::<2>(&mut control)?, [5, 2]);
    control.write_all(&[1, 1, b'a', 1, b'b'])?;
    assert_eq!(read::<2>(&mut control)?, [1, 0]);
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let response = read::<10>(&mut control)?;
    assert_eq!(&response[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let port = u16::from_be_bytes([response[8], response[9]]);
    let socket = UdpSocket::bind((LOCAL, 0))?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let request = [0, 0, 0, 1, 127, 0, 0, 1, 0, 1, b'x'];
    socket.send_to(&request, (LOCAL, port))?;
    origin.set_read_timeout(Some(TIMEOUT))?;
    let mut buf = [0; 128];
    let (n, peer) = receive(origin, &mut buf)?;
    assert_eq!(&buf[..n], b"x");
    origin.send_to(b"x", peer)?;
    let (n, _) = receive(&socket, &mut buf)?;
    assert_eq!(&buf[..n], &request);
    Ok(())
}

#[test]
fn bypass_probe_filters_private_ips_before_the_socks_handoff() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let listener = TcpListener::bind((LOCAL, 0))?;
    let mut settings: Settings = serde_json::from_value(json!({
        "xray_binary":binary,
        "services":[{"name":"Example","own_route":true,"domains":["full:example.org"],
            "allow_direct_bypass":true,"check_url":"https://example.org","interval_seconds":60}],
        "direct_bypass":{"mode":"socks","socks":listener.local_addr()?}
    }))?;
    settings.socks_port = None;
    settings.http_port = Some(1);
    let engine = Single::start(&paths, &settings, &[node("A", 1)])?;
    let client = engine.bypass_client().unwrap();
    let fetch = move |url: &str| {
        client
            .get(url)
            .timeout(TIMEOUT)
            .send()
            .and_then(|r| r.error_for_status())
    };
    for ip in ["127.0.0.1", "192.168.1.1", "[::1]", "localhost"] {
        assert!(fetch(&format!("http://{ip}/")).is_err());
    }
    let task = thread::spawn(move || fetch("http://192.0.2.1/"));
    let mut peer = accept(&listener)?;
    assert_eq!(read::<3>(&mut peer)?, [5, 1, 0]);
    peer.write_all(&[5, 0])?;
    assert_eq!(read::<10>(&mut peer)?, [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]);
    peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])?;
    headers(&mut peer)?;
    peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
    drop(peer);
    assert_eq!(task.join().unwrap()?.status(), 204);
    Ok(())
}

#[test]
fn xray_hot_updates_keep_live_tunnels_and_send_udp_through_mixed() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let listener = TcpListener::bind((LOCAL, 0))?;
    let front = listener.local_addr()?;
    let relay = Relay::mixed_listener(listener)?;
    let mut settings = Settings {
        xray_binary: binary.clone(),
        http_port: None,
        socks_port: None,
        mixed_port: Some(front.port()),
        udp: true,
        proxy_auth: Some(ProxyAuth {
            username: "a".into(),
            password: "b".into(),
        }),
        ..Default::default()
    };
    let mut reserved = Vec::new();
    let mut nodes = Vec::new();
    let mut listeners = Vec::new();
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for tag in ["a", "b", "c", "d"] {
        let listener = TcpListener::bind((LOCAL, 0))?;
        let (socket, upstream) = crate::engine::reserve_port()?;
        reserved.push(socket);
        nodes.push(node(tag, upstream.port()));
        inbounds.push(
            json!({"tag":tag,"protocol":"vless","listen":LOCAL,"port":upstream.port(),
            "settings":{"clients":[{"id":UUID}],"decryption":"none"}}),
        );
        outbounds.push(json!({"tag":tag,"protocol":"freedom","settings":{
            "redirect":listener.local_addr()?.to_string(),"finalRules":[{"action":"allow","ip":[LOCAL]}]}}));
        rules.push(json!({"type":"field","inboundTag":[tag],"outboundTag":tag}));
        listeners.push(listener);
    }
    let udp = UdpSocket::bind(listeners[1].local_addr()?)?;
    let server_api = Api::new(&paths, &binary)?;
    {
        let mut plan = Plan::prepare(&settings, &nodes[..3], &Registry::new())?;
        let (_, config) = plan.configure(&settings, &server_api.socket)?;
        server_api.check(&config)?;
    }
    // Keep the fixture addresses distinct until Xray can take ownership.
    drop(reserved);
    let _server =
        Server(server_api.launch(
            &json!({"inbounds":inbounds,"outbounds":outbounds,"routing":{"rules":rules}}),
        )?);
    let mut engine = Single::start(&paths, &settings, &nodes[..3])?;
    let pid = engine.child.id();
    let path = engine.api.socket.clone();
    assert!(engine.api.ready()?);
    let probe_address = engine.registry[&identity(&nodes[0])?.0].address;
    let mut unauthenticated = connect(probe_address)?;
    unauthenticated.write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")?;
    assert!(headers(&mut unauthenticated)?.starts_with(b"HTTP/1.1 407"));
    probe(&engine, &nodes[2], &listeners[2])?;
    engine.select(Some(&nodes[0]))?;
    relay.set(Some(engine.route()))?;
    let (mut client, mut origin) = tunnel(front, &listeners[0])?;
    engine.select(Some(&nodes[1]))?;
    tunnel(front, &listeners[1])?;
    check_udp(front, &udp)?;
    engine.sync(
        &settings,
        &[nodes[0].clone(), nodes[1].clone(), nodes[3].clone()],
    )?;
    assert!(engine.client(&nodes[2]).is_none());
    assert!(engine.select(Some(&nodes[2])).is_err());
    probe(&engine, &nodes[3], &listeners[3])?;
    engine.select(Some(&nodes[3]))?;
    tunnel(front, &listeners[3])?;
    client.write_all(b"z")?;
    assert_eq!(read::<1>(&mut origin)?, *b"z");
    assert!(engine.stats()?["b"].1 > 0);
    engine.sync(&settings, &nodes[1..2])?;
    let override_status = String::from_utf8(engine.api.call("bi", &["main"], None)?)?;
    assert_eq!(
        override_status
            .lines()
            .nth(1)
            .unwrap()
            .split_whitespace()
            .nth(1),
        Some("block")
    );
    engine.select(Some(&nodes[1]))?;
    tunnel(front, &listeners[1])?;
    engine.sync(&settings, &nodes)?;
    probe(&engine, &nodes[2], &listeners[2])?;
    assert_eq!(pid, engine.child.id());
    assert!(engine.alive());
    drop(engine);
    assert!(!Path::new(&path).exists());
    relay.set(None)?;
    balance_tests::check_balance(&paths, &settings, &nodes, &listeners, &relay, front)?;
    check_main_direct(&paths, &settings, &nodes, &listeners, &relay, front)?;
    check_routing(&paths, &mut settings, &nodes, &listeners, &relay, front)?;
    Ok(())
}

fn check_main_direct(
    paths: &Paths,
    base: &Settings,
    nodes: &[Node],
    listeners: &[TcpListener],
    relay: &Relay,
    front: SocketAddr,
) -> Result<()> {
    use crate::storage::State;
    relay.set(None)?;
    let mut settings = base.clone();
    settings.allow_direct = true;
    settings.internet_check_urls = vec!["https://example.invalid/".into()];
    settings.drain_seconds = 0;
    let local = TcpListener::bind((LOCAL, 0))?;
    let denied = TcpListener::bind((LOCAL, 0))?;
    let target = local.local_addr()?.to_string();
    let mut engine = Single::start(paths, &settings, nodes)?;
    let before = engine.pid();
    let mut state = State {
        main_direct: true,
        internet: Some(true),
        ..Default::default()
    };
    engine.balance(&settings, nodes, &state)?;
    relay.attach_direct(engine.route(), &engine.service_ports)?;
    let forbidden = |listener: &TcpListener| -> Result<()> {
        listener.set_nonblocking(true)?;
        let _client = request(front, &listener.local_addr()?.to_string())?;
        thread::sleep(Duration::from_millis(150));
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        Ok(())
    };
    forbidden(&local)?;
    // Give only this test network a private destination exception. A proxy
    // rule has higher priority, so it still uses the main balancer.
    settings.routing.direct = vec!["127.0.0.1/32".into()];
    settings.routing.proxy = vec![format!("port:{}", local.local_addr()?.port())];
    settings.routing.block = vec![format!("port:{}", denied.local_addr()?.port())];
    settings.balance.mode = balance::Mode::Random;
    engine.reconfigure(&settings, nodes, None)?;
    engine.balance(&settings, nodes, &state)?;
    forbidden(&denied)?;
    let (mut client, mut origin) = tunnel_to(front, &target, &local)?;
    engine.balance(&settings, nodes, &state)?;
    relay.attach_direct(engine.route(), &engine.service_ports)?;
    engine.select(Some(&nodes[0]))?;
    relay.set(Some(engine.route()))?.unwrap().finish();
    tunnel_to(front, &target, &listeners[0])?;
    client.write_all(b"z")?;
    assert_eq!(read::<1>(&mut origin)?, *b"z");
    assert_eq!(engine.pid(), before);
    engine.select(None)?;
    state.main_direct = false;
    state.internet = Some(false);
    engine.balance(&settings, nodes, &state)?;
    forbidden(&local)?;
    relay.set(None)?;
    Ok(())
}

fn check_routing(
    paths: &Paths,
    settings: &mut Settings,
    nodes: &[Node],
    listeners: &[TcpListener],
    relay: &Relay,
    front: SocketAddr,
) -> Result<()> {
    use crate::routing::{DefaultRoute, Routing, Service};
    let direct = TcpListener::bind((LOCAL, 0))?;
    let denied = TcpListener::bind((LOCAL, 0))?;
    let forbidden = |address: SocketAddr| -> Result<()> {
        denied.set_nonblocking(true)?;
        let _client = request(front, &address.to_string())?;
        thread::sleep(Duration::from_millis(150));
        assert_eq!(denied.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        Ok(())
    };
    settings.routing = Routing {
        direct: vec!["127.0.0.1/32".into()],
        proxy: vec!["port:1,3-4".into()],
        block: vec![format!("port:{}", denied.local_addr()?.port())],
        ..Default::default()
    };
    settings.services = vec![Service {
        name: "Example".into(),
        check_url: "https://service.invalid/".into(),
        interval_seconds: 60,
        domains: vec!["domain:service.invalid".into()],
        own_route: true,
        fixed_node: None,
        node_filter: Default::default(),
        allow_direct: false,
        allow_direct_bypass: false,
        volume_check: None,
        listen: None,
    }];
    let mut engine = Single::start(paths, settings, &nodes[..2])?;
    engine.select(Some(&nodes[0]))?;
    assert!(engine.select_service(0, None, true, false).is_err());
    engine.select_service(0, Some(&nodes[1]), false, false)?;
    relay.set(Some(engine.route()))?;
    tunnel(front, &listeners[0])?;
    tunnel_to(front, "service.invalid:1", &listeners[1])?;
    tunnel_to(front, &direct.local_addr()?.to_string(), &direct)?;
    forbidden(denied.local_addr()?)?;
    engine.sync(settings, &nodes[..3])?;
    probe(&engine, &nodes[2], &listeners[2])?;
    engine.select_service(0, Some(&nodes[2]), false, false)?;
    tunnel_to(front, "service.invalid:1", &listeners[2])?;
    tunnel(front, &listeners[0])?;
    engine.sync(settings, &nodes[..2])?;
    let info = String::from_utf8(engine.api.call("bi", &["svc-0"], None)?)?;
    assert_eq!(
        info.lines().nth(1).unwrap().split_whitespace().nth(1),
        Some("block")
    );
    // Replace rules, direct network permissions and node registrations on the
    // same Xray. Existing streams and probe endpoints must remain intact.
    let pid = engine.child.id();
    let endpoint = engine.probe_endpoint(&nodes[0]).unwrap().0;
    let (mut client, mut remote) = tunnel(front, &listeners[0])?;
    let mut revised = settings.clone();
    revised.routing = Routing {
        default: DefaultRoute::Direct,
        proxy: vec!["port:1".into()],
        ..Default::default()
    };
    revised.services.clear();
    engine.reconfigure(&revised, &nodes[..3], Some(&nodes[0]))?;
    assert_eq!(engine.probe_endpoint(&nodes[0]).unwrap().0, endpoint);
    assert!(
        engine
            .select_service(0, Some(&nodes[1]), false, false)
            .is_err()
    );
    forbidden(denied.local_addr()?)?;
    tunnel_to(front, "service.invalid:1", &listeners[0])?;
    probe(&engine, &nodes[2], &listeners[2])?;
    // Rust accepts the balanced delimiters; Go rejects this lookahead.
    let mut rejected = revised.clone();
    rejected.routing.block = vec!["regexp:(?!)".into()];
    assert!(
        engine
            .reconfigure(&rejected, &nodes[..2], Some(&nodes[1]))
            .is_err()
    );
    probe(&engine, &nodes[2], &listeners[2])?;
    tunnel(front, &listeners[0])?;
    engine.reconfigure(settings, &nodes[..2], Some(&nodes[1]))?;
    assert!(engine.client(&nodes[2]).is_none());
    engine.select_service(0, Some(&nodes[0]), false, false)?;
    tunnel_to(front, "service.invalid:1", &listeners[0])?;
    tunnel_to(front, &direct.local_addr()?.to_string(), &direct)?;
    tunnel(front, &listeners[1])?;
    client.write_all(b"z")?;
    assert_eq!(read::<1>(&mut remote)?, *b"z");
    assert_eq!(pid, engine.child.id());
    assert!(engine.alive());
    relay.set(None)?;
    drop(engine);
    settings.routing = Routing {
        default: DefaultRoute::Direct,
        ..Default::default()
    };
    settings.services[0].allow_direct = true;
    let engine = Single::start(paths, settings, &nodes[..2])?;
    engine.select(Some(&nodes[0]))?;
    engine.select_service(0, None, true, false)?;
    relay.set(Some(engine.route()))?;
    forbidden(denied.local_addr()?)?;
    Ok(())
}

#[test]
fn sniffing_only_applies_to_main_listeners() -> Result<()> {
    for sniffing in [false, true] {
        let settings = Settings {
            sniffing,
            mixed_port: Some(10810),
            services: vec![crate::routing::Service {
                name: "Example".into(),
                check_url: "https://service.invalid/".into(),
                interval_seconds: 60,
                own_route: true,
                listen: Some(crate::routing::ServiceListen {
                    socks_port: Some(10811),
                    http_port: None,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut plan = Plan::prepare(&settings, &[node("A", 4567)], &Registry::new())?;
        let (_, config) = plan.configure(&settings, "/unused")?;
        let detectors: Vec<_> = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|exit| exit["protocol"] == "loopback")
            .collect();
        assert_eq!(detectors.len(), if sniffing { 3 } else { 0 });
        for exit in detectors {
            let tag = &exit["tag"];
            let source = tag.as_str().unwrap().strip_prefix("sniff-").unwrap();
            assert!(matches!(source, "http" | "socks" | "mixed"));
            assert_eq!(exit["settings"]["inboundTag"], *tag);
            assert_eq!(
                exit["settings"]["sniffing"],
                json!({"enabled":true, "routeOnly":true, "destOverride":["http","tls"]})
            );
            let rule = config["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["outboundTag"] == *tag)
                .unwrap();
            assert_eq!(rule["inboundTag"], json!([source]));
            assert_eq!(rule["network"], "tcp");
            assert_eq!(rule["ip"], json!(["0.0.0.0/0", "::/0"]));
        }
    }
    Ok(())
}

#[test]
fn xray_sniffing_routes_by_host_and_sni_and_preserves_ip_blocks() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let main = TcpListener::bind((LOCAL, 0))?;
    let service = TcpListener::bind((LOCAL, 0))?;
    let private = TcpListener::bind((LOCAL, 0))?;
    let upstream = |name: &str, port: u16| Node {
        name: name.into(),
        outbound: json!({"protocol":"socks","settings":{"servers":[{"address":LOCAL,"port":port}]}}),
    };
    let nodes = [
        upstream("main", main.local_addr()?.port()),
        upstream("service", service.local_addr()?.port()),
    ];
    let mut settings = Settings {
        sniffing: true,
        xray_binary: binary,
        routing: crate::routing::Routing {
            block: vec!["domain:blocked.invalid".into(), "192.0.2.2".into()],
            direct: vec!["domain:direct.invalid".into()],
            ..Default::default()
        },
        services: vec![crate::routing::Service {
            name: "Example".into(),
            check_url: "https://service.invalid/".into(),
            interval_seconds: 60,
            domains: vec!["domain:service.invalid".into()],
            own_route: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut engine = Single::start(&paths, &settings, &nodes)?;
    let front = engine.route().socks.unwrap();
    engine.select(Some(&nodes[0]))?;
    engine.select_service(0, Some(&nodes[1]), false, false)?;
    let send = |ip: [u8; 4], port: u16, body: &[u8]| -> Result<TcpStream> {
        let mut client = connect(front)?;
        client.write_all(&[5, 1, 0])?;
        assert_eq!(read::<2>(&mut client)?, [5, 0]);
        client.write_all(&[5, 1, 0, 1])?;
        client.write_all(&ip)?;
        client.write_all(&port.to_be_bytes())?;
        assert_eq!(&read::<10>(&mut client)?[..2], &[5, 0]);
        client.write_all(body)?;
        Ok(client)
    };
    let routed =
        |listener: &TcpListener, port: u16, body: &[u8]| -> Result<(TcpStream, TcpStream)> {
            let mut client = send([192, 0, 2, 1], port, body)?;
            let mut peer = accept(listener)?;
            assert_eq!(read::<3>(&mut peer)?, [5, 1, 0]);
            peer.write_all(&[5, 0])?;
            let [hi, lo] = port.to_be_bytes();
            assert_eq!(read::<10>(&mut peer)?, [5, 1, 0, 1, 192, 0, 2, 1, hi, lo]);
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])?;
            let mut received = vec![0; body.len()];
            peer.read_exact(&mut received)?;
            assert_eq!(received, body);
            peer.write_all(b"y")?;
            assert_eq!(read::<1>(&mut client)?, *b"y");
            Ok((client, peer))
        };
    let request = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    routed(&main, 80, request("ordinary.invalid").as_bytes())?;
    let (mut client, mut peer) = routed(&service, 80, request("service.invalid").as_bytes())?;
    settings.sniffing = false;
    engine.reconfigure(&settings, &nodes, Some(&nodes[0]))?;
    engine.select_service(0, Some(&nodes[1]), false, false)?;
    routed(&main, 80, request("service.invalid").as_bytes())?;
    settings.sniffing = true;
    engine.reconfigure(&settings, &nodes, Some(&nodes[0]))?;
    engine.select_service(0, Some(&nodes[1]), false, false)?;
    client.write_all(b"z")?;
    assert_eq!(read::<1>(&mut peer)?, *b"z");
    #[allow(
        deprecated,
        reason = "Use the same ring provider as the other TLS fixtures"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(tls.into(), "service.invalid".try_into()?)?
        .write_tls(&mut hello)?;
    routed(&service, 443, &hello)?;

    let mut named = connect(engine.route().http.unwrap())?;
    named.write_all(b"CONNECT blocked.invalid:80 HTTP/1.1\r\nHost: blocked.invalid:80\r\n\r\n")?;
    assert!(headers(&mut named)?.starts_with(b"HTTP/1.1 200"));
    named.write_all(request("service.invalid").as_bytes())?;
    let _domain = send([192, 0, 2, 1], 80, request("blocked.invalid").as_bytes())?;
    let _ip = send([192, 0, 2, 2], 80, request("service.invalid").as_bytes())?;
    let _private = send(
        [127, 0, 0, 1],
        private.local_addr()?.port(),
        request("direct.invalid").as_bytes(),
    )?;
    thread::sleep(Duration::from_millis(150));
    for listener in [&main, &service, &private] {
        listener.set_nonblocking(true)?;
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
    Ok(())
}

#[test]
fn xray_loads_geo_rules_only_from_configured_assets() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    // Minimal GeoIPList (ZZ: 127.0.0.1/32) and GeoSiteList (ZZ: example.org).
    std::fs::write(
        root.path().join("geoip.dat"),
        b"\x0a\x0e\x0a\x02ZZ\x12\x08\x0a\x04\x7f\x00\x00\x01\x10\x20",
    )?;
    std::fs::write(
        root.path().join("geosite.dat"),
        b"\x0a\x15\x0a\x02ZZ\x12\x0f\x08\x03\x12\x0bexample.org",
    )?;
    let mut settings = Settings {
        xray_binary: binary,
        geo_dir: Some(root.path().to_string_lossy().into_owned()),
        ..Default::default()
    };
    settings.routing.block = vec![
        "geoip:zz".into(),
        "geosite:zz".into(),
        "regexp:^test[0-9]+$".into(),
        "keyword:example".into(),
    ];
    let nodes = [node("a", 4567)];
    let mut api = Api::new(&paths, &settings.xray_binary)?;
    api.geo_dir = settings.geo_dir.clone();
    let mut plan = Plan::prepare(&settings, &nodes, &Registry::new())?;
    let (_, config) = plan.configure(&settings, &api.socket)?;
    api.check(&config)?;
    drop(plan);
    let _engine = Single::start(&paths, &settings, &nodes)?;
    Ok(())
}

#[test]
fn control_waits_for_xray_to_finish_setting_socket_permissions() -> Result<()> {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let api = Api::new(&paths, "xray")?;
    assert!(!api.ready()?);
    let _socket = UnixListener::bind(&api.socket)?;
    for (mode, ready) in [(0o755, false), (0o660, false), (0o600, true)] {
        std::fs::set_permissions(&api.socket, std::fs::Permissions::from_mode(mode))?;
        assert_eq!(api.ready()?, ready);
    }
    Ok(())
}

#[test]
fn xray_chain_updates_replace_only_the_dialer_and_keep_service_routes_scoped() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let api = Api::new(&paths, &binary)?;
    let settings = Settings {
        xray_binary: binary,
        proxy_auth: Some(ProxyAuth {
            username: "a".into(),
            password: "b".into(),
        }),
        services: vec![crate::routing::Service {
            name: "Example".into(),
            check_url: "https://service.invalid/".into(),
            interval_seconds: 60,
            domains: vec!["domain:service.invalid".into()],
            own_route: true,
            fixed_node: None,
            node_filter: Default::default(),
            allow_direct: false,
            allow_direct_bypass: false,
            volume_check: None,
            listen: None,
        }],
        ..Default::default()
    };
    let origin = TcpListener::bind((LOCAL, 0))?;
    let spawn = |redirect: SocketAddr, count| -> Result<_> {
        let listeners = (0..count)
            .map(|_| crate::engine::reserve_port())
            .collect::<Result<Vec<_>>>()?;
        let addresses = listeners.iter().map(|(_, addr)| *addr).collect::<Vec<_>>();
        let inbounds = addresses
            .iter()
            .map(|addr| {
                json!({
                    "protocol":"vless","listen":LOCAL,"port":addr.port(),
                    "settings":{"clients":[{"id":UUID}],"decryption":"none"}
                })
            })
            .collect::<Vec<_>>();
        drop(listeners);
        let mut server = Server(api.launch(&json!({
            "inbounds":inbounds,
            "outbounds":[{"protocol":"freedom","settings":{
                "redirect":redirect.to_string(),"finalRules":[{"action":"allow","ip":[LOCAL]}]
            }}]
        }))?);
        let start = Instant::now();
        while connect(addresses[0]).is_err() {
            ensure!(
                server.0.try_wait()?.is_none() && start.elapsed() < TIMEOUT,
                "test server failed to start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        Ok((server, addresses))
    };
    let (_exit, exits) = spawn(origin.local_addr()?, 1)?;
    let (_entry, entries) = spawn(exits[0], 2)?;
    // The advertised exit port cannot reach the test server without its dialer.
    let chains = entries
        .iter()
        .map(|entry| Node {
            name: "chain".into(),
            outbound: json!([node("exit", 1).outbound, node("hop", entry.port()).outbound]),
        })
        .collect::<Vec<_>>();
    assert_ne!(tag(&chains[0]), tag(&chains[1]));
    let mut plan = Plan::prepare(&settings, &chains[..1], &Registry::new())?;
    let (_, config) = plan.configure(&settings, &api.socket)?;
    api.check(&config)?;
    plan.release();
    let mut engine = Single::start(&paths, &settings, &chains[..1])?;
    let pid = engine.child.id();
    let front = engine.route().http.unwrap();
    for i in [0, 1, 0] {
        let chain = &chains[i];
        engine.sync(&settings, std::slice::from_ref(chain))?;
        assert_eq!(engine.child.id(), pid);
        assert!(engine.client(&chains[1 - i]).is_none());
        probe(&engine, chain, &origin)?;
        engine.select(Some(chain))?;
        engine.select_service(0, Some(chain), false, false)?;
        tunnel(front, &origin)?;
        tunnel_to(front, "service.invalid:1", &origin)?;
        assert_eq!(engine.aliases.lock().unwrap().len(), 1);
    }
    Ok(())
}

fn tls_node(name: &str, port: u16) -> Node {
    let mut profile = node(name, port);
    profile.outbound["streamSettings"] = json!({"network":"raw","security":"tls","tlsSettings":{"serverName":"edge.invalid","fingerprint":"chrome"}});
    profile
}

#[test]
fn node_bypass_validates_settings_and_preserves_aliases() -> Result<()> {
    let mut settings =
        serde_json::from_str::<Settings>(r#"{"subscription_url":"https://panel.invalid/list"}"#)?;
    assert!(settings.node_bypass.is_empty());
    for (name, mode) in [
        ("  ", "fragment"),
        ("bad\nname", "fragment"),
        ("https://secret.invalid", "fragment"),
        ("A", "auto"),
        ("A", "Fragment"),
        ("A", "direct"),
    ] {
        settings.node_bypass = BTreeMap::from([(name.into(), mode.into())]);
        assert!(settings.validate_for_save().is_err());
    }
    settings.node_bypass = BTreeMap::from([("A".into(), "fragment".into())]);
    settings.validate_for_save()?;
    let mut manual = settings.clone();
    manual.subscription_url.clear();
    manual.manual_links = vec!["trojan://fixture@edge.invalid:443#a".into()];
    assert!(manual.validate_for_save().is_err());
    manual.manual_links = vec!["trojan://fixture@edge.invalid:443#A".into()];
    manual.validate_for_save()?;
    manual.manual_links = vec!["hy2://fixture@edge.invalid:443#A".into()];
    assert!(manual.validate_for_save().is_err());
    let plain = node("A", 443);
    let mut udp = plain.clone();
    udp.outbound = json!({"protocol":"hysteria","settings":{"address":"node.test","port":443,"version":2},
        "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"node.test","alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":"fixture"}}});
    let mut split = tls_node("A", 443);
    split.outbound["streamSettings"]["network"] = json!("xhttp");
    split.outbound["streamSettings"]["xhttpSettings"] =
        json!({"downloadSettings":{"network":"xhttp","security":"tls"}});
    for unsupported in [plain, udp, split] {
        unsupported.validated_hops()?;
        assert!(
            Plan::prepare(
                &settings,
                std::slice::from_ref(&unsupported),
                &Registry::new()
            )
            .is_err()
        );
        let mut data =
            crate::subscription::Subscription::from_manual(vec![unsupported, tls_node("a", 443)]);
        fragment::filter(&settings, &mut data);
        assert_eq!(data.nodes.len(), 1);
        assert_eq!(data.nodes[0].name, "a");
        assert!(matches!(
            data.skipped.last(),
            Some(crate::subscription::SkippedNode::Entry { index: 1, .. })
        ));
    }
    let a = tls_node("A", 443);
    let b = tls_node("a", 443);
    assert_eq!(tag(&a), tag(&b));
    let mut plan = Plan::prepare(&settings, &[a.clone(), b.clone()], &Registry::new())?;
    assert_eq!(plan.registry.len(), 2);
    let (_, config) = plan.configure(&settings, "/unused")?;
    assert_eq!(config["outbounds"][0]["protocol"], "blackhole");
    assert!(!config["routing"].to_string().contains("dial-node-"));
    let standard = tag(&a).unwrap();
    assert!(plan.registry[&standard].dialers.is_empty());
    let split_tag = plan::fragment_tag(&standard);
    assert!(!split_tag.starts_with(&standard));
    assert_eq!(plan.registry[&split_tag].dialers.len(), 1);
    let mut chained = a.clone();
    chained.outbound = json!([b.outbound, a.outbound]);
    chained.outbound[1]["settings"]["vnext"][0]["address"] = json!("::1");
    let plan = Plan::prepare(&settings, &[chained], &Registry::new())?;
    assert_eq!(plan.outbounds[0]["settings"]["redirect"], "[::1]:443");
    for pair in plan.outbounds.windows(2) {
        assert_eq!(
            pair[0]["tag"],
            pair[1]["streamSettings"]["sockopt"]["dialerProxy"]
        );
    }
    Ok(())
}

#[test]
fn node_bypass_fragments_only_the_requested_alias_on_live_xray() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let settings = Settings {
        xray_binary: binary.clone(),
        node_bypass: BTreeMap::from([("A".into(), "fragment".into())]),
        proxy_auth: Some(ProxyAuth {
            username: "a".into(),
            password: "b".into(),
        }),
        services: vec![crate::routing::Service {
            name: "Example".into(),
            check_url: "https://service.invalid/".into(),
            interval_seconds: 60,
            domains: vec!["domain:service.invalid".into()],
            own_route: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let identity = rcgen::generate_simple_self_signed(vec!["edge.invalid".into()])?;
    let pin = ring::digest::digest(&ring::digest::SHA256, identity.cert.der())
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<String>();
    let echo = TcpListener::bind((LOCAL, 0))?;
    let tap = TcpListener::bind((LOCAL, 0))?;
    let (reserved, backend) = crate::engine::reserve_port()?;
    let mut selected = tls_node("A", tap.local_addr()?.port());
    selected.outbound["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = json!(pin);
    let mut other = selected.clone();
    other.name = "a".into();
    let nodes = [other, selected];
    let config = json!({"log":{"loglevel":"none"},"inbounds":[{"protocol":"vless","listen":LOCAL,"port":backend.port(),
        "settings":{"clients":[{"id":UUID}],"decryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{
        "certificates":[{"certificate":identity.cert.pem().lines().collect::<Vec<_>>(),"key":identity.signing_key.serialize_pem().lines().collect::<Vec<_>>()}]}}}],
        "outbounds":[{"protocol":"freedom","settings":{"redirect":echo.local_addr()?.to_string(),"finalRules":[{"action":"allow","ip":[LOCAL]}]}}]});
    let api = Api::new(&paths, &binary)?;
    drop(reserved);
    let _server = Server(api.launch(&config)?);
    let mut engine = Single::start(&paths, &settings, &nodes)?;
    let pid = engine.child.id();
    let tap = std::sync::Arc::new(tap);
    let front = engine.route().http.unwrap();
    for step in 0..5 {
        if step == 2 {
            engine.sync(&settings, &nodes[..1])?;
            assert!(engine.client(&nodes[1]).is_none());
            engine.sync(&settings, &nodes)?;
        }
        let tap = tap.clone();
        let worker = thread::spawn(move || -> Result<usize> {
            let mut from = accept(&tap)?;
            let mut to = connect(backend)?;
            let header = read::<5>(&mut from)?;
            assert_eq!(header[0], 22);
            to.write_all(&header)?;
            let mut client = from.try_clone()?;
            let mut server = to.try_clone()?;
            let upload = thread::spawn(move || {
                let _ = std::io::copy(&mut client, &mut server);
                let _ = server.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut to, &mut from);
            let _ = from.shutdown(std::net::Shutdown::Write);
            upload.join().unwrap();
            Ok(u16::from_be_bytes([header[3], header[4]]) as usize)
        });
        match step {
            0 => probe(&engine, &nodes[0], &echo)?,
            1 => probe(&engine, &nodes[1], &echo)?,
            2 => {
                engine.select(Some(&nodes[1]))?;
                tunnel(front, &echo)?;
            }
            3 => {
                engine.select(Some(&nodes[0]))?;
                engine.select_service(0, Some(&nodes[1]), false, false)?;
                tunnel_to(front, "service.invalid:1", &echo)?;
            }
            _ => {
                let preflight = crate::engine::HandoverProbe::start(&settings, &nodes[1])?;
                tunnel(preflight.route.http.unwrap(), &echo)?;
            }
        }
        let length = worker.join().unwrap()?;
        if step == 0 {
            assert!(length > 200);
        } else {
            assert!(
                (100..=200).contains(&length),
                "first TLS record length {length}"
            );
        }
    }
    assert_eq!(engine.child.id(), pid);
    Ok(())
}

#[path = "intercept_xray.rs"]
mod intercept_xray;
