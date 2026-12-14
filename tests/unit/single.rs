use super::*;
use crate::{relay::Relay, storage::ProxyAuth};
use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    path::Path,
};

const LOCAL: &str = "127.0.0.1";
const UUID: &str = "f3d31fdb-ca94-454d-bc34-246680795e2a";
const TIMEOUT: Duration = Duration::from_secs(5);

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
    check_routing(&paths, &mut settings, &nodes, &listeners, &relay, front)?;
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
        allow_direct: false,
        allow_direct_bypass: false,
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
            allow_direct: false,
            allow_direct_bypass: false,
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
