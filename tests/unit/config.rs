use super::*;
use crate::subscription;

#[test]
fn xray_routes_only_the_enabled_listeners() -> Result<()> {
    let subscription = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: node.test, port: 443, password: example}]",
    )?;
    for (http, socks, expected) in [
        (Some(18081), None, vec!["http"]),
        (None, Some(18082), vec!["socks"]),
        (Some(18081), Some(18082), vec!["http", "socks"]),
    ] {
        let config = private_config(&subscription.nodes[0], http, socks)?;
        crate::test_fixtures::xray_accepts(&config)?;
        let inbounds = config["inbounds"].as_array().unwrap();
        let protocols: Vec<_> = inbounds
            .iter()
            .map(|entry| entry["protocol"].as_str().unwrap())
            .collect();
        assert_eq!(protocols, expected);
        assert_eq!(config["routing"]["rules"][0]["inboundTag"], json!(expected));
    }
    assert!(private_config(&subscription.nodes[0], None, None).is_err());
    Ok(())
}

fn fixture_auth() -> ProxyAuth {
    ProxyAuth {
        username: "nahashed".into(),
        password: "sample%23:@/".into(),
    }
}

#[test]
fn xray_authenticates_each_enabled_inbound_on_loopback() -> Result<()> {
    let subscription = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: node.test, port: 443, password: example}]",
    )?;
    let auth = fixture_auth();
    for (http, socks) in [
        (Some(18081), None),
        (None, Some(18082)),
        (Some(18081), Some(18082)),
    ] {
        let config = listener_config(&subscription.nodes[0], http, socks, Some(&auth))?;
        crate::test_fixtures::xray_accepts(&config)?;
        for inbound in config["inbounds"].as_array().unwrap() {
            assert_eq!(inbound["listen"], "127.0.0.1");
            let settings = &inbound["settings"];
            assert_eq!(
                settings["accounts"],
                json!([{"user":auth.username,"pass":auth.password}])
            );
            if inbound["protocol"] == "socks" {
                assert_eq!(settings["auth"], "password");
                assert_eq!(settings["udp"], false);
            }
        }
    }
    Ok(())
}

#[test]
fn protected_xray_rejects_unauthenticated_clients() -> Result<()> {
    use crate::{engine::Engine, storage::Settings};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpStream,
        time::Duration,
    };
    let Ok(xray_binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        eprintln!("Set PROXYWATCH_TEST_XRAY to run the inbound authentication checks.");
        return Ok(());
    };
    let settings = Settings {
        xray_binary,
        proxy_auth: Some(fixture_auth()),
        ..Settings::default()
    };
    let subscription = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: 127.0.0.1, port: 1, password: example}]",
    )?;
    let engine = Engine::start(&settings, &subscription.nodes[0])?;
    let timeout = Some(Duration::from_secs(3));
    let mut http = TcpStream::connect(engine.route.http.unwrap())?;
    http.set_read_timeout(timeout)?;
    http.write_all(b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n")?;
    let mut status = String::new();
    BufReader::new(http).read_line(&mut status)?;
    assert_eq!(status.split_whitespace().nth(1), Some("407"));
    let mut socks = TcpStream::connect(engine.route.socks.unwrap())?;
    socks.set_read_timeout(timeout)?;
    socks.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    socks.read_exact(&mut method)?;
    assert_eq!(method, [5, 0xff]);
    Ok(())
}
