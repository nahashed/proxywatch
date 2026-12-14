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
        let config = listener_config(
            &subscription.nodes[0],
            [http, socks, None],
            Some(&auth),
            false,
        )?;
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
    use crate::{
        single::Single,
        storage::{Paths, Settings},
    };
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
        mixed_port: Some(18080),
        proxy_auth: Some(fixture_auth()),
        ..Settings::default()
    };
    let subscription = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: 127.0.0.1, port: 1, password: example}]",
    )?;
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let engine = Single::start(&paths, &settings, &subscription.nodes)?;
    let route = engine.route();
    let timeout = Some(Duration::from_secs(3));
    for remote in [route.http.unwrap(), route.mixed.unwrap()] {
        let mut http = TcpStream::connect(remote)?;
        http.set_read_timeout(timeout)?;
        http.write_all(
            b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n",
        )?;
        let mut status = String::new();
        BufReader::new(http).read_line(&mut status)?;
        assert_eq!(status.split_whitespace().nth(1), Some("407"));
    }
    for remote in [route.socks.unwrap(), route.mixed.unwrap()] {
        let mut socks = TcpStream::connect(remote)?;
        socks.set_read_timeout(timeout)?;
        socks.write_all(&[5, 1, 0])?;
        let mut method = [0; 2];
        socks.read_exact(&mut method)?;
        assert_eq!(method, [5, 0xff]);
    }
    Ok(())
}

#[test]
fn mixed_only_and_combined_configs_route_udp_to_the_selected_node() -> Result<()> {
    let nodes = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: node.test, port: 443, password: example}]",
    )?;
    for ports in [
        [None, None, Some(18080)],
        [Some(18081), Some(18082), Some(18080)],
    ] {
        for udp in [false, true] {
            let config = listener_config(&nodes.nodes[0], ports, Some(&fixture_auth()), udp)?;
            crate::test_fixtures::xray_accepts(&config)?;
            let tags = &config["routing"]["rules"][0]["inboundTag"];
            assert_eq!(
                tags.as_array().unwrap().len(),
                ports.iter().flatten().count()
            );
            assert_eq!(config["routing"]["rules"][0]["outboundTag"], "selected");
            for inbound in config["inbounds"].as_array().unwrap() {
                assert_eq!(inbound["listen"], "127.0.0.1");
                assert!(tags.as_array().unwrap().contains(&inbound["protocol"]));
                let options = &inbound["settings"];
                if inbound["protocol"] == "http" {
                    assert!(options.get("udp").is_none());
                } else {
                    assert_eq!(options["auth"], "password");
                    assert_eq!(options["udp"], udp);
                    if udp {
                        assert_eq!(options["ip"], "127.0.0.1");
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn authenticated_udp_associate_advertises_a_loopback_socket_on_both_listeners() -> Result<()> {
    use crate::{
        single::Single,
        storage::{Paths, Settings},
    };
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::Duration,
    };
    let Ok(xray_binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
        return Ok(());
    };
    let auth = fixture_auth();
    let settings = Settings {
        xray_binary,
        http_port: None,
        mixed_port: Some(18080),
        udp: true,
        proxy_auth: Some(auth.clone()),
        ..Default::default()
    };
    let nodes = subscription::parse(
        b"proxies: [{name: fixture, type: hysteria2, server: 127.0.0.1, port: 1, password: example}]",
    )?;
    let root = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(root.path().to_owned()))?;
    let engine = Single::start(&paths, &settings, &nodes.nodes)?;
    let route = engine.route();
    for remote in [route.socks.unwrap(), route.mixed.unwrap()] {
        let mut stream = TcpStream::connect(remote)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(&[5, 1, 2])?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply)?;
        assert_eq!(reply, [5, 2]);
        let mut credentials = vec![1];
        for part in [&auth.username, &auth.password] {
            credentials.push(part.len() as u8);
            credentials.extend_from_slice(part.as_bytes());
        }
        stream.write_all(&credentials)?;
        stream.read_exact(&mut reply)?;
        assert_eq!(reply, [1, 0]);
        stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
        let mut association = [0; 10];
        stream.read_exact(&mut association)?;
        assert_eq!(&association[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
        // Xray may allocate a separate UDP relay for the association.
        let port = u16::from_be_bytes([association[8], association[9]]);
        assert_ne!(port, 0);
        assert_eq!(
            std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse
        );
    }
    Ok(())
}

#[test]
fn reserved_port_cannot_signal_readiness_before_xray_binds() -> Result<()> {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let (reservation, address) = crate::engine::reserve_port()?;
    let inherited = reservation.try_clone()?;
    drop(reservation);
    assert_eq!(
        TcpListener::bind(address).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());

    // Rebinding a released port would race other tests for the same address.
    inherited.listen(1)?;
    let _client = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    Ok(())
}
