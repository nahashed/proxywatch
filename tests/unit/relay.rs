use super::*;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    sync::mpsc,
    time::Instant,
};

const WAIT: Duration = Duration::from_secs(5);

#[test]
fn distinguishes_missing_addresses_and_protocols_from_port_conflicts() {
    let address = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    for code in [
        nix::libc::EADDRNOTAVAIL,
        nix::libc::EAFNOSUPPORT,
        nix::libc::EPROTONOSUPPORT,
    ] {
        let error = bind_error(address, 12345, io::Error::from_raw_os_error(code));
        let text = error.to_string();
        assert!(text.contains("::1") && text.contains("IPv6"));
        assert!(!text.contains("12345"));
    }
    let error = bind_error(address, 12345, io::ErrorKind::AddrInUse.into());
    assert_eq!(error.to_string(), message!(port_unavailable, 12345));
}

fn listener() -> io::Result<TcpListener> {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn route(proxy: &TcpListener) -> io::Result<Route> {
    let address = Some(proxy.local_addr()?);
    Ok(Route {
        http: address,
        socks: address,
        mixed: address,
    })
}

fn connect(front: SocketAddr, backend: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let client = TcpStream::connect_timeout(&front, WAIT)?;
    let upstream = accept(backend)?;
    for socket in [&client, &upstream] {
        socket.set_read_timeout(Some(WAIT))?;
        socket.set_write_timeout(Some(WAIT))?;
    }
    Ok((client, upstream))
}

fn accept(backend: &TcpListener) -> io::Result<TcpStream> {
    let until = Instant::now() + WAIT;
    let upstream = loop {
        match backend.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    };
    upstream.set_nonblocking(false)?;
    Ok(upstream)
}

fn transfer((client, upstream): &mut (TcpStream, TcpStream), byte: u8) -> io::Result<()> {
    let mut buf = [0];
    client.write_all(&[byte])?;
    upstream.read_exact(&mut buf)?;
    assert_eq!(buf[0], byte);
    upstream.write_all(&[byte + 1])?;
    client.read_exact(&mut buf)?;
    assert_eq!(buf[0], byte + 1);
    Ok(())
}

#[test]
fn old_http_and_socks_sessions_survive_until_the_last_client_leaves() -> Result<()> {
    let http = listener()?;
    let socks = listener()?;
    let http_address = http.local_addr()?;
    let socks_address = socks.local_addr()?;
    let relay = Relay::start(vec![
        (http, Protocol::Http, false),
        (socks, Protocol::Socks, false),
    ])?;
    let first = listener()?;
    let second = listener()?;
    relay.set(Some(route(&first)?))?;
    let mut old_http = connect(http_address, &first)?;
    let mut old_socks = connect(socks_address, &first)?;
    transfer(&mut old_http, 1)?;
    let (engine, retired) = mpsc::channel::<()>();
    let _drain = relay
        .set(Some(route(&second)?))?
        .unwrap()
        .drain(engine, WAIT)
        .unwrap();
    let mut new_http = connect(http_address, &second)?;
    let mut new_socks = connect(socks_address, &second)?;
    transfer(&mut new_http, 2)?;
    transfer(&mut new_socks, 3)?;
    transfer(&mut old_http, 4)?;
    drop(old_http);
    transfer(&mut old_socks, 5)?;
    assert_eq!(retired.try_recv(), Err(mpsc::TryRecvError::Empty));
    drop(old_socks);
    assert_eq!(
        retired.recv_timeout(WAIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    transfer(&mut new_http, 6)?;
    Ok(())
}

#[test]
fn timeout_cancellation_and_shutdown_close_both_halves_even_on_idle_clients() -> Result<()> {
    for case in ["disabled", "deadline", "revoked", "shutdown"] {
        let http = listener()?;
        let front = http.local_addr()?;
        let relay = Relay::start(vec![(http, Protocol::Http, false)])?;
        let first = listener()?;
        relay.set(Some(route(&first)?))?;
        let (mut client, mut upstream) = connect(front, &first)?;
        let timeout = match case {
            "disabled" => Duration::ZERO,
            "deadline" => Duration::from_millis(30),
            _ => Duration::from_secs(600),
        };
        let (engine, retired) = mpsc::channel::<()>();
        let drain = relay.set(None)?.unwrap().drain(engine, timeout);
        assert_eq!(drain.is_none(), case == "disabled");
        match case {
            "revoked" => drop(drain),
            "shutdown" => drop(relay),
            _ => (),
        }
        assert_eq!(
            retired.recv_timeout(WAIT),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "{case}"
        );
        for socket in [&mut client, &mut upstream] {
            assert_eq!(socket.read(&mut [0])?, 0, "{case}");
        }
    }
    Ok(())
}

#[test]
fn an_unused_route_needs_no_grace_period() -> Result<()> {
    let relay = Relay::bind(
        Ipv4Addr::LOCALHOST.into(),
        [Some(0), None, None],
        [None, None, None],
        [],
    )?;
    let first = listener()?;
    relay.set(Some(route(&first)?))?;
    assert!(relay.set(None)?.unwrap().drain((), WAIT).is_none());
    Ok(())
}

#[test]
fn mixed_listener_routes_both_protocols_and_closes_when_no_route_is_selected() -> Result<()> {
    let mixed = listener()?;
    let front = mixed.local_addr()?;
    let relay = Relay::start(vec![(mixed, Protocol::Mixed, false)])?;
    let proxy = listener()?;
    relay.set(Some(Route {
        http: None,
        socks: None,
        mixed: Some(proxy.local_addr()?),
    }))?;
    for byte in [b'C', 5] {
        let mut sockets = connect(front, &proxy)?;
        transfer(&mut sockets, byte)?;
    }
    relay.set(None)?;
    let mut client = TcpStream::connect_timeout(&front, WAIT)?;
    client.set_read_timeout(Some(WAIT))?;
    assert_eq!(client.read(&mut [0])?, 0);
    assert_eq!(
        proxy.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn activation_queues_the_first_client_until_selection_then_closes_on_outage() -> Result<()> {
    let http = listener()?;
    let front = http.local_addr()?;
    let relay = Relay::bind(
        front.ip(),
        [Some(front.port()), None, None],
        [Some(http), None, None],
        [],
    )?;
    let mut client = TcpStream::connect_timeout(&front, WAIT)?;
    client.set_read_timeout(Some(WAIT))?;
    client.write_all(&[7])?;
    let proxy = listener()?;
    thread::sleep(Duration::from_millis(30));
    relay.set(Some(route(&proxy)?))?;
    let mut upstream = accept(&proxy)?;
    upstream.set_read_timeout(Some(WAIT))?;
    let mut buf = [0];
    upstream.read_exact(&mut buf)?;
    assert_eq!(buf, [7]);
    relay.set(None)?;
    let mut second = TcpStream::connect_timeout(&front, WAIT)?;
    second.set_read_timeout(Some(WAIT))?;
    assert_eq!(second.read(&mut buf)?, 0);
    Ok(())
}

#[test]
fn pacing_validates_settings_and_uses_the_first_transport() -> Result<()> {
    use serde_json::json;
    let mut settings = crate::storage::Settings {
        subscription_url: "https://example.invalid/fixture".into(),
        ..Default::default()
    };
    assert!(settings.connection_pacing.is_none());
    let limits = ConnectionPacing {
        max_new: 2,
        window_ms: 100,
    };
    for invalid in [
        ConnectionPacing {
            max_new: 0,
            ..limits
        },
        ConnectionPacing {
            window_ms: 0,
            ..limits
        },
    ] {
        settings.connection_pacing = Some(invalid);
        assert!(settings.validate().is_err());
    }
    settings.connection_pacing = Some(limits);
    settings.validate()?;
    let raw = json!({"streamSettings":{"network":"tcp"}});
    let ws = json!({"streamSettings":{"network":"ws"}});
    for out in [
        json!({}),
        raw.clone(),
        json!({"streamSettings":{"network":"raw"}}),
        json!([ws, raw]),
    ] {
        assert!(limits.applies_to(&out));
    }
    for out in [
        ws.clone(),
        json!([raw, ws]),
        json!({"mux":{"enabled":true}}),
        json!({"streamSettings":{"network":"hysteria"}}),
    ] {
        assert!(!limits.applies_to(&out));
    }
    Ok(())
}

#[test]
fn listeners_share_a_rolling_window_and_waiters_follow_the_new_route() -> Result<()> {
    let http = listener()?;
    let socks = listener()?;
    let http_address = http.local_addr()?;
    let socks_address = socks.local_addr()?;
    let relay = Relay::start(vec![
        (http, Protocol::Http, false),
        (socks, Protocol::Socks, false),
    ])?;
    let first = listener()?;
    let next = listener()?;
    let limit = ConnectionPacing {
        max_new: 1,
        window_ms: 280,
    };
    relay.set_named(
        Some(route(&first)?),
        "first",
        Some(limit),
        Default::default(),
    )?;
    let start = Instant::now();
    let mut active = connect(http_address, &first)?;
    let mut waiting = TcpStream::connect_timeout(&socks_address, WAIT)?;
    waiting.write_all(&[7])?;
    transfer(&mut active, 5)?;
    let mut upstream = accept(&first)?;
    upstream.set_read_timeout(Some(WAIT))?;
    let mut buf = [0];
    upstream.read_exact(&mut buf)?;
    assert_eq!(buf, [7]);
    assert!(start.elapsed() >= Duration::from_millis(275));
    let stats = relay.sessions.pacing_stats();
    assert_eq!((stats.admitted, stats.delayed), (2, 1));

    let slow = ConnectionPacing {
        window_ms: 60_000,
        ..limit
    };
    relay.set_named(Some(route(&first)?), "slow", Some(slow), Default::default())?;
    let _client = connect(http_address, &first)?;
    let mut pending = TcpStream::connect_timeout(&socks_address, WAIT)?;
    pending.write_all(&[9])?;
    thread::sleep(Duration::from_millis(30));
    assert_eq!(relay.sessions.counts().get("slow"), Some(&1));
    relay.set_named(Some(route(&next)?), "next", Some(slow), Default::default())?;
    let mut switched = accept(&next)?;
    switched.set_read_timeout(Some(WAIT))?;
    switched.read_exact(&mut buf)?;
    assert_eq!(buf, [9]);
    Ok(())
}
