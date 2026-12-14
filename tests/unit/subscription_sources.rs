use super::*;
use std::{
    io::{BufRead, BufReader, ErrorKind, Write},
    net::{SocketAddr, TcpListener},
    thread,
};

const BODY: &str = "hy2://fixture@host.test:443#Node";

fn serve(
    listener: TcpListener,
    status: &'static str,
    headers: &'static str,
    body: &'static str,
) -> thread::JoinHandle<Result<Vec<String>>> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let request = BufReader::new(&socket)
            .lines()
            .map_while(std::result::Result::ok)
            .take_while(|l| !l.is_empty())
            .collect::<Vec<_>>();
        write!(
            socket,
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(request)
    })
}

fn route(address: SocketAddr) -> Option<Route> {
    Some(Route {
        http: Some(address),
        socks: None,
        mixed: None,
    })
}

#[test]
fn strict_refresh_never_makes_a_direct_request() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0")?;
    origin.set_nonblocking(true)?;
    let settings = Settings {
        subscription_url: format!("http://{}/secret", origin.local_addr()?),
        refresh_route: RefreshRoute::Proxy,
        ..Default::default()
    };
    assert!(load(&settings).is_err());
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let proxy_route = route(proxy.local_addr()?);
    let server = serve(proxy, "502 Bad Gateway", "", "");
    let error = load_via(&settings, proxy_route).err().unwrap();
    assert!(!format!("{error:?}").contains("secret"));
    server.join().unwrap()?;
    assert_eq!(origin.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn auto_refresh_uses_authenticated_proxy_and_preserves_headers() -> Result<()> {
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let proxy_route = route(proxy.local_addr()?);
    let server = serve(proxy, "200 OK", "Profile-Title: Fixture\r\n", BODY);
    let settings = Settings {
        subscription_url: "http://127.0.0.1:1/source".into(),
        refresh_route: RefreshRoute::Auto,
        proxy_auth: Some(crate::storage::ProxyAuth {
            username: "user".into(),
            password: "pass".into(),
        }),
        ..Default::default()
    };
    let data = load_via(&settings, proxy_route)?;
    assert_eq!(data.metadata.unwrap().title.as_deref(), Some("Fixture"));
    let request = server.join().unwrap()?;
    assert_eq!(request[0], "GET http://127.0.0.1:1/source HTTP/1.1");
    assert!(
        request
            .iter()
            .any(|line| line.eq_ignore_ascii_case("proxy-authorization: Basic dXNlcjpwYXNz"))
    );
    Ok(())
}

#[test]
fn auto_can_retry_direct_while_direct_always_skips_proxy() -> Result<()> {
    for mode in [RefreshRoute::Auto, RefreshRoute::Direct] {
        let origin = TcpListener::bind("127.0.0.1:0")?;
        let settings = Settings {
            subscription_url: format!("http://{}/source", origin.local_addr()?),
            refresh_route: mode,
            ..Default::default()
        };
        let proxy = TcpListener::bind("127.0.0.1:0")?;
        let proxy_route = route(proxy.local_addr()?);
        let direct = serve(origin, "200 OK", "", BODY);
        let proxy_server = if mode == RefreshRoute::Auto {
            Some(serve(proxy.try_clone()?, "503 Service Unavailable", "", ""))
        } else {
            None
        };
        let data = load_via(&settings, proxy_route)?;
        assert_eq!(data.nodes[0].name, "Node");
        assert_eq!(direct.join().unwrap()?[0], "GET /source HTTP/1.1");
        if let Some(server) = proxy_server {
            server.join().unwrap()?;
        }
        proxy.set_nonblocking(true)?;
        assert_eq!(proxy.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
    Ok(())
}

#[test]
fn hwid_rejection_keeps_metadata_and_does_not_retry_direct_or_log_urls() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0")?;
    let settings = Settings {
        subscription_url: format!("http://{}/private-token", origin.local_addr()?),
        refresh_route: RefreshRoute::Auto,
        ..Default::default()
    };
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    let proxy_route = route(proxy.local_addr()?);
    let server = serve(
        proxy,
        "403 Forbidden",
        "x-hwid-max-devices-reached: true\r\nannounce: base64:RGV2aWNlIGxpbWl0\r\nprofile-web-page-url: https://example.invalid/private-token\r\n",
        "",
    );
    let error = load_via(&settings, proxy_route).err().unwrap();
    assert!(!format!("{error:?}").contains("private-token"));
    let panel = error.downcast_ref::<PanelNotices>().unwrap();
    assert_eq!(panel.0, ["Device limit"]);
    assert!(panel.1.as_ref().unwrap().rejected());
    server.join().unwrap()?;
    origin.set_nonblocking(true)?;
    assert_eq!(origin.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn rejected_panels_keep_safe_notices_even_with_usable_nodes_or_http_errors() -> Result<()> {
    for (status, body) in [
        ("200 OK", "vless://fixture@0.0.0.0:1#Plan%20expired"),
        (
            "403 Forbidden",
            "vless://fixture@0.0.0.0:1#Plan%20expired\nhy2://fixture@host.test:443#Node",
        ),
        (
            "200 OK",
            "proxies:\n - {name: Plan expired, server: 0.0.0.0, port: 1}\n - {name: Node, type: hy2, server: host.test, port: 443, password: fixture}",
        ),
    ] {
        let origin = TcpListener::bind("127.0.0.1:0")?;
        let settings = Settings {
            subscription_url: format!("http://{}/private-token", origin.local_addr()?),
            ..Default::default()
        };
        let server = serve(origin, status, "x-hwid-max-devices-reached: true\r\n", body);
        let error = load(&settings).err().unwrap();
        server.join().unwrap()?;
        let panel = error.downcast_ref::<PanelNotices>().unwrap();
        assert!(panel.1.as_ref().unwrap().rejected());
        assert_eq!(panel.0, ["Plan expired"]);
        assert!(!error.to_string().contains("fixture"));
    }
    Ok(())
}
