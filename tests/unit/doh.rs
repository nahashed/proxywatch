use super::*;
use crate::{single::Single, storage::Paths};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
};

#[test]
fn resolver_is_optional_and_requires_https() -> Result<()> {
    let settings: Settings =
        serde_json::from_value(json!({"subscription_url":"https://example.org"}))?;
    assert!(settings.resolve_doh.is_none());
    for invalid in [
        "http://127.0.0.1/",
        "https://user:pass@dns.test/",
        "https://dns.test/#secret",
        "https://dns.test:0/",
        "https://dns.test/ a",
    ] {
        let mut settings = settings.clone();
        settings.resolve_doh = Some(invalid.into());
        assert!(settings.validate_for_save().is_err());
    }
    settings.validate_for_save()
}

fn reply(kind: u16, ip: &[u8]) -> Vec<u8> {
    let mut bytes = wire::question("edge.invalid", kind).unwrap();
    bytes[2] = 0x81;
    if !ip.is_empty() {
        bytes[7] = 1;
        bytes.extend_from_slice(&[192, 12, 0, kind as u8, 0, 1, 0, 0, 0, 60, 0, ip.len() as u8]);
        bytes.extend_from_slice(ip);
    }
    bytes
}

#[test]
fn rejects_truncated_mismatched_and_cyclic_responses() {
    let mut answer = reply(wire::A, &[127, 0, 0, 1]);
    for len in 0..answer.len() {
        assert!(wire::answer(&answer[..len], "edge.invalid", wire::A).is_none());
    }
    assert!(wire::answer(&answer, "other.invalid", wire::A).is_none());
    assert!(wire::answer(&answer, "edge.invalid", wire::AAAA).is_none());
    let offset = wire::question("edge.invalid", wire::A).unwrap().len();
    answer[offset + 1] = offset as u8;
    assert!(wire::answer(&answer, "edge.invalid", wire::A).is_none());
}

#[test]
fn follows_only_matching_aliases_and_uses_the_shortest_ttl() {
    let mut bytes = reply(wire::A, &[]);
    bytes[7] = 2;
    bytes.extend_from_slice(&[192, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'x', 192, 17]);
    bytes.extend_from_slice(&[
        1, b'x', 192, 17, 0, 1, 0, 1, 0, 0, 0, 20, 0, 4, 127, 0, 0, 1,
    ]);
    assert_eq!(
        wire::answer(&bytes, "edge.invalid", wire::A),
        Some(Some(("127.0.0.1".parse().unwrap(), 9)))
    );
    let offset = bytes.len() - 17;
    bytes[offset] = b'y';
    assert_eq!(wire::answer(&bytes, "edge.invalid", wire::A), Some(None));
}

#[test]
fn rewriting_preserves_names_and_requires_every_hop() -> Result<()> {
    let mut resolver = Resolver::new(&Settings {
        resolve_doh: Some("https://127.0.0.1:1/".into()),
        ..Default::default()
    })?;
    for (key, ip) in [("a.test", "192.0.2.1"), ("b.test", "192.0.2.2")] {
        resolver.entries.insert(
            key.into(),
            Entry {
                address: Some(ip.parse()?),
                expires: Instant::now() + Duration::from_secs(10),
            },
        );
    }
    for protocol in ["http", "socks"] {
        let mut proxy =
            json!({"protocol":protocol,"settings":{"servers":[{"address":"a.test","port":1080}]}});
        assert!(rewrite(&mut proxy, &resolver.entries).is_some());
        assert_eq!(proxy["settings"]["servers"][0]["address"], "192.0.2.1");
    }
    let original = Node {
        name: "chain".into(),
        outbound: json!([
            {"protocol":"vless","settings":{"vnext":[{"address":"a.test"}]},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"explicit.test"},"xhttpSettings":{"host":"http.test","extra":{"downloadSettings":{"address":"b.test","security":"tls"}}}}},
            {"protocol":"hysteria","settings":{"address":"b.test"},"streamSettings":{"security":"tls"}}
        ]),
    };
    let mut nodes = vec![original.clone()];
    resolver.replace(&mut nodes);
    assert!(resolver.original[0] == original);
    let hops = &nodes[0].outbound;
    assert_eq!(hops[0]["settings"]["vnext"][0]["address"], "192.0.2.1");
    let stream = &hops[0]["streamSettings"];
    assert_eq!(stream["tlsSettings"]["serverName"], "explicit.test");
    assert_eq!(stream["xhttpSettings"]["host"], "http.test");
    let download = &stream["xhttpSettings"]["extra"]["downloadSettings"];
    assert_eq!(download["address"], "192.0.2.2");
    assert_eq!(download["tlsSettings"]["serverName"], "b.test");
    assert_eq!(hops[1]["settings"]["address"], "192.0.2.2");
    resolver.entries.get_mut("b.test").unwrap().address = None;
    assert!(resolver.resolve(&mut nodes).is_some());
    assert!(nodes.is_empty());
    assert!(resolver.failed.contains_key("chain"));
    assert!(resolver.resolve(&mut nodes).is_none());
    Ok(())
}

fn fixture() -> Result<(Client, Url, thread::JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let url = Url::parse(&format!("https://{}/dns-query", listener.local_addr()?))?;
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    #[expect(
        deprecated,
        reason = "Loopback fixture uses the same ring provider as reqwest 0.12"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der())
                .into(),
        )?;
    let certificate = reqwest::Certificate::from_der(identity.cert.der())?;
    let client = Client::builder()
        .no_proxy()
        .add_root_certificate(certificate)
        .build()?;
    let worker = thread::spawn(move || -> Result<()> {
        let server = Arc::new(server);
        for (kind, answer) in [
            (wire::A, reply(wire::A, &[127, 0, 0, 1])),
            (wire::A, reply(wire::A, &[])),
            (
                wire::AAAA,
                reply(wire::AAAA, &std::net::Ipv6Addr::LOCALHOST.octets()),
            ),
            (wire::A, vec![0]),
            (wire::A, reply(wire::A, &[127, 0, 0, 1])),
        ] {
            let stream = listener.accept()?.0;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let tls = rustls::ServerConnection::new(server.clone())?;
            let mut conn = BufReader::new(rustls::StreamOwned::new(tls, stream));
            let mut first = String::new();
            conn.read_line(&mut first)?;
            assert_eq!(first, "POST /dns-query HTTP/1.1\r\n");
            for line in (&mut conn).lines() {
                let line = line?;
                if line.is_empty() {
                    break;
                }
                assert!(!line.to_ascii_lowercase().starts_with("x-hwid:"));
            }
            let query = wire::question("edge.invalid", kind).unwrap();
            let mut data = vec![0; query.len()];
            conn.read_exact(&mut data)?;
            assert_eq!(data, query);
            let writer = conn.get_mut();
            write!(
                writer,
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: 59\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            )?;
            writer.write_all(&answer)?;
            writer.flush()?;
        }
        Ok(())
    });
    Ok((client, url, worker))
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn doh_refresh_switches_live_xray_and_blocks_after_expiry() -> Result<()> {
    let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    // The second TLS backend listens on ::1. Keep other bind failures visible.
    if let Err(error) = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
        if error.kind() == std::io::ErrorKind::AddrNotAvailable
            || matches!(
                error.raw_os_error(),
                Some(nix::libc::EAFNOSUPPORT | nix::libc::EPROTONOSUPPORT)
            )
        {
            eprintln!("Skipping live DoH refresh test because IPv6 loopback is unavailable");
            return Ok(());
        }
        return Err(error.into());
    }
    let dir = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    let settings = Settings {
        xray_binary: binary.clone(),
        ..Default::default()
    };
    let (client, url, worker) = fixture()?;
    let mut resolver = Resolver::new(&settings)?;
    resolver.service = Some((client, url));
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let identity = rcgen::generate_simple_self_signed(vec!["edge.invalid".into()])?;
    let pin = ring::digest::digest(&ring::digest::SHA256, identity.cert.der())
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<String>();
    let mut nodes = vec![Node {
        name: "edge".into(),
        outbound: json!({
            "protocol":"trojan","settings":{"servers":[{"address":"edge.invalid","port":port,"password":"fixture"}]},
            "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"pinnedPeerCertSha256":pin}}
        }),
    }];
    let mut guards = Vec::new();
    for (host, value) in [("127.0.0.1", "A"), ("::1", "B")] {
        let echo = TcpListener::bind(("127.0.0.1", 0))?;
        let redirect = echo.local_addr()?.to_string();
        thread::spawn(move || {
            for mut stream in echo
                .incoming()
                .flatten()
                .take(if value == "A" { 2 } else { 1 })
            {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                for line in BufReader::new(&stream).lines().map_while(Result::ok) {
                    if line.is_empty() {
                        break;
                    }
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\n{value}"
                );
            }
        });
        let config = json!({"log":{"loglevel":"none"},"inbounds":[{"protocol":"trojan","listen":host,"port":port,
          "settings":{"clients":[{"password":"fixture"}]},"streamSettings":{"security":"tls","tlsSettings":{
          "certificates":[{"certificate":identity.cert.pem().lines().collect::<Vec<_>>(),"key":identity.signing_key.serialize_pem().lines().collect::<Vec<_>>()}]}}}],
          "outbounds":[{"protocol":"freedom","settings":{"redirect":redirect,"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]});
        let mut child = ChildGuard(
            Command::new(&binary)
                .args(["run", "-c", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()?,
        );
        serde_json::to_writer(child.0.stdin.take().unwrap(), &config)?;
        guards.push(child);
    }
    resolver.replace(&mut nodes);
    assert!(resolver.next().unwrap().duration_since(Instant::now()) <= Duration::from_secs(1));
    assert!(resolver.refresh(&mut nodes).is_none());
    assert_eq!(
        nodes[0].outbound["streamSettings"]["tlsSettings"]["serverName"],
        "edge.invalid"
    );
    let mut engine = Single::start(&paths, &settings, &nodes)?;
    let front = engine.route().http.unwrap();
    let http = Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{front}"))?)
        .timeout(Duration::from_secs(4))
        .build()?;
    for (step, expected) in [Some("A"), Some("B"), None, Some("A")]
        .into_iter()
        .enumerate()
    {
        engine.select(nodes.first())?;
        let response = http
            .get("http://127.0.0.1:1/")
            .send()
            .and_then(|r| r.error_for_status()?.text());
        if let Some(value) = expected {
            assert_eq!(response?, value);
        } else {
            assert!(resolver.failed.contains_key("edge"));
            assert!(response.is_err());
        }
        if step == 3 {
            break;
        }
        if step == 0 {
            thread::sleep(
                resolver
                    .next()
                    .unwrap()
                    .saturating_duration_since(Instant::now()),
            );
        } else {
            resolver.deadline = Some(Instant::now());
            resolver.entries.get_mut("edge.invalid").unwrap().expires = Instant::now();
        }
        assert!(resolver.refresh(&mut nodes).is_some());
        engine.sync(&settings, &nodes)?;
        assert!(engine.alive());
        assert_eq!(engine.route().http, Some(front));
    }
    worker.join().unwrap()
}

#[test]
fn wireguard_doh_resolves_every_peer_or_skips_the_whole_node() -> Result<()> {
    let mut resolver = Resolver::new(&Settings {
        resolve_doh: Some("https://127.0.0.1:1/".into()),
        ..Default::default()
    })?;
    for (key, ip) in [("a.test", "192.0.2.1"), ("b.test", "2001:db8::1")] {
        resolver.entries.insert(
            key.into(),
            Entry {
                address: Some(ip.parse()?),
                expires: Instant::now() + Duration::from_secs(10),
            },
        );
    }
    let original = Node {
        name: "fixture".into(),
        outbound: json!({"protocol":"wireguard",
        "settings":{"peers":[{"endpoint":"a.test:1"},{"endpoint":"b.test:2"},{"endpoint":"[::1]:3"}]}}),
    };
    let mut nodes = vec![original.clone()];
    resolver.replace(&mut nodes);
    assert!(resolver.original[0] == original);
    let peers = &nodes[0].outbound["settings"]["peers"];
    assert_eq!(peers[0]["endpoint"], "192.0.2.1:1");
    assert_eq!(peers[1]["endpoint"], "[2001:db8::1]:2");
    assert_eq!(peers[2]["endpoint"], "[::1]:3");
    resolver.entries.get_mut("b.test").unwrap().address = None;
    resolver.resolve(&mut nodes);
    assert!(nodes.is_empty());
    assert_eq!(
        resolver.failed.get("fixture"),
        Some(&FailureStage::Handshake)
    );
    Ok(())
}
