use super::*;
use tokio::time::{sleep, timeout};

fn endpoint(listener: &TcpListener) -> Endpoint {
    (
        listener.local_addr().unwrap(),
        ProxyAuth {
            username: "probe".into(),
            password: "temporary".into(),
        },
    )
}

async fn reply(listener: &UdpSocket, mode: &str) {
    let mut msg = vec![0; 512];
    let (n, peer) = listener.recv_from(&mut msg).await.unwrap();
    msg.truncate(n);
    msg[2] = 0x81;
    msg[3] = 0x80;
    msg[7] = 1;
    msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
    match mode {
        "valid" => {}
        "stale-first" => {
            msg[0] ^= 1;
            listener.send_to(&msg, peer).await.unwrap();
            msg[0] ^= 1;
        }
        "stale" => msg[0] ^= 1,
        "name" => msg[13] = b'z',
        "address" => *msg.last_mut().unwrap() ^= 1,
        "length" => msg.resize(513, 0),
        "servfail" => msg[3] |= 2,
        _ => unreachable!(),
    }
    listener.send_to(&msg, peer).await.unwrap();
}

#[tokio::test]
async fn transient_send_error_retries_with_fresh_id_and_preserves_errno() {
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut ids = vec![];
    let send = async |socket: &UdpSocket, packet: &[u8]| {
        ids.push([packet[0], packet[1]]);
        if ids.len() == 1 {
            return Err(io::Error::from_raw_os_error(1));
        }
        socket.send(packet).await
    };
    let ((m, d), ()) = timeout(BUDGET, async {
        tokio::join!(
            dns(addr, Instant::now() + BUDGET, 3, send),
            reply(&listener, "valid")
        )
    })
    .await
    .unwrap();
    assert_eq!(m.result, Outcome::Ok);
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert_eq!(d.retries, 4);
    let first = d.first_failure.unwrap();
    assert_eq!(first.stage, UdpStage::Send);
    assert_eq!(first.errno, Some(1));
    assert!(d.failure.is_none());
}

#[tokio::test]
async fn persistent_send_error_stops_after_one_retry() {
    let mut attempts = 0;
    let addr = (Ipv4Addr::LOCALHOST, PORTS[2]).into();
    let send = async |_: &UdpSocket, _: &[u8]| {
        attempts += 1;
        Err(io::Error::from_raw_os_error(1))
    };
    let (m, d) = timeout(BUDGET, dns(addr, Instant::now() + BUDGET, 0, send))
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(m.result, Outcome::Failed);
    assert_eq!(d.retries, 1);
    for f in [d.first_failure.unwrap(), d.failure.unwrap()] {
        assert_eq!(f.stage, UdpStage::Send);
        assert_eq!(f.errno, Some(1));
    }
}

#[tokio::test]
async fn slow_error_or_os_timeout_does_not_trigger_retry() {
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::PermissionDenied] {
        let addr = (Ipv4Addr::LOCALHOST, PORTS[2]).into();
        let send = async |_: &UdpSocket, _: &[u8]| {
            if kind == io::ErrorKind::PermissionDenied {
                sleep(FAST_FAILURE + Duration::from_millis(10)).await;
            }
            Err(kind.into())
        };
        let (m, d) = dns(addr, Instant::now() + BUDGET, 0, send).await;
        assert_eq!(
            m.result == Outcome::Timeout,
            kind == io::ErrorKind::TimedOut
        );
        assert_eq!(d.retries, 0);
        assert_eq!(d.failure.unwrap().stage, UdpStage::Send);
    }
}

#[tokio::test]
async fn stale_datagram_is_ignored_until_own_answer_or_original_deadline() {
    for mode in ["stale-first", "stale"] {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let ((m, d), ()) = tokio::join!(
            dns(addr, deadline, 0, UdpSocket::send),
            reply(&listener, mode)
        );
        assert_eq!(d.ignored_ids, 1);
        assert_eq!(d.retries, 0);
        if mode == "stale" {
            assert_eq!(m.result, Outcome::Timeout);
            let failure = d.failure.unwrap();
            assert_eq!(failure.stage, UdpStage::Receive);
            assert_eq!(failure.id_match, Some(false));
        } else {
            assert_eq!(m.result, Outcome::Ok);
            assert!(d.failure.is_none());
        }
    }
}

#[tokio::test]
async fn invalid_answer_twice_fails_guard_with_header_diagnostics_only() {
    for bad in ["name", "address", "length", "servfail"] {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = endpoint(&TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let responder = async {
            reply(&listener, bad).await;
            reply(&listener, bad).await;
        };
        let (checks, ()) = timeout(BUDGET, async {
            tokio::join!(check_with(Some(addr), &proxy, 0, BUDGET, None), responder)
        })
        .await
        .unwrap();
        assert_eq!(checks.failure(), Some(Reason::Dns));
        assert!(checks.http.is_none());
        let d = checks.dns_udp.unwrap();
        assert_eq!(d.retries, 1);
        let encoded = serde_json::to_string(&checks).unwrap();
        assert!(!encoded.contains(xray::DNS_NAME));
        assert_eq!(serde_json::from_str::<Checks>(&encoded).unwrap(), checks);
        for f in [d.first_failure.unwrap(), d.failure.unwrap()] {
            assert_eq!(f.stage, UdpStage::Answer);
            assert_eq!(f.id_match, Some(true));
            assert_eq!(f.rcode, Some(if bad == "servfail" { 2 } else { 0 }));
            assert_eq!(f.response_bytes.unwrap() > 512, bad == "length");
            assert!(f.errno.is_none());
        }
    }
}

#[test]
fn snapshots_before_udp_diagnostics_are_readable() {
    let previous = serde_json::json!({
        "checked_at": 1, "budget_ms": 1500, "consecutive_failures": 1,
        "dns": {"result": "failed", "elapsed_ms": 0},
        "relay": {
            "active": 0, "queued": 0, "peak_active": 1, "peak_queued": 0,
            "completed": 1, "overflows": 0, "timeouts": 0, "errors": 0, "servfail": 0
        },
        "http": null
    });
    let checks: Checks = serde_json::from_value(previous).unwrap();
    assert!(checks.dns_udp.is_none());
    assert_eq!(checks.relay.unwrap().control, Default::default());
    assert_eq!(checks.failure(), Some(Reason::Dns));
}

#[tokio::test]
async fn an_open_proxy_cannot_fake_success_or_hold_the_guard() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy = endpoint(&listener);
    for delayed in [false, true] {
        let responder = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            for byte in b"HTTP/1.1 204 No Content\r\n\r\n" {
                if delayed {
                    sleep(Duration::from_millis(30)).await;
                }
                if socket.write_u8(*byte).await.is_err() {
                    break;
                }
            }
        };
        let budget = Duration::from_millis(120);
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(check_with(None, &proxy, 0, budget, None), responder)
        })
        .await
        .unwrap();
        assert_eq!(result.failure(), Some(Reason::Request));
        assert_eq!(result.dns, None);
        assert_eq!(result.http.unwrap().result, Outcome::Timeout);
        assert_eq!(result.consecutive_failures, 1);
        assert_eq!(result.budget_ms, 120);
    }
}

#[tokio::test]
async fn responder_only_serves_the_current_nonce() {
    for path in ["/stale", "/expected"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = async {
            let mut socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            socket
                .write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut bytes = vec![];
            socket.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        let (result, bytes) = tokio::join!(respond(&listener, "/expected"), sender);
        assert_eq!(result.is_ok(), path == "/expected");
        assert_eq!(bytes.starts_with(b"HTTP/1.1 204 "), path == "/expected");
    }
}

#[tokio::test]
async fn wildcard_listener_conflict_prevents_the_http_check() {
    let occupied = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = occupied.local_addr().unwrap().port();
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let result = timeout(Duration::from_secs(1), http(&endpoint(&proxy), port))
        .await
        .unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn failed_dns_skips_http_and_counts_failed_rounds() {
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = endpoint(&TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let first = check_with(Some(addr), &proxy, 0, Duration::from_millis(40), None).await;
    assert_eq!(first.failure(), Some(Reason::Dns));
    assert_eq!(first.dns.unwrap().result, Outcome::Timeout);
    let diag = first.dns_udp.unwrap();
    assert_eq!(diag.retries, 0);
    assert!(diag.first_failure.is_none());
    assert_eq!(diag.failure.unwrap().stage, UdpStage::Receive);
    assert!(first.http.is_none());
    assert_eq!(first.consecutive_failures, 1);
    drop(listener);
    let second = check_with(Some(addr), &proxy, 0, BUDGET, Some(first)).await;
    assert_eq!(second.dns.unwrap().result, Outcome::Failed);
    assert!(second.http.is_none());
    assert_eq!(second.consecutive_failures, 2);
}
