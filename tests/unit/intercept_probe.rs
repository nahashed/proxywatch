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

#[tokio::test]
async fn dns_needs_its_own_id_question_and_answer() {
    for bad in ["", "id", "name", "address", "length"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let responder = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let n = usize::from(socket.read_u16().await.unwrap());
            let mut msg = vec![0; n];
            socket.read_exact(&mut msg).await.unwrap();
            msg[2] = 0x81;
            msg[3] = 0x80;
            msg[7] = 1;
            msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
            match bad {
                "id" => msg[0] ^= 1,
                "name" => msg[13] = b'z',
                "address" => *msg.last_mut().unwrap() ^= 1,
                _ => {}
            }
            socket
                .write_u16(if bad == "length" {
                    u16::MAX
                } else {
                    msg.len() as u16
                })
                .await
                .unwrap();
            socket.write_all(&msg).await.unwrap();
        };
        let (result, ()) = tokio::join!(dns(listener.local_addr().unwrap()), responder);
        assert_eq!(result.is_some(), bad.is_empty());
    }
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
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = endpoint(&listener);
    let first = check_with(Some(addr), &proxy, 0, Duration::from_millis(40), None).await;
    assert_eq!(first.failure(), Some(Reason::Dns));
    assert_eq!(first.dns.unwrap().result, Outcome::Timeout);
    assert!(first.http.is_none());
    assert_eq!(first.consecutive_failures, 1);
    drop(listener);
    let second = check_with(Some(addr), &proxy, 0, BUDGET, Some(first)).await;
    assert_eq!(second.dns.unwrap().result, Outcome::Failed);
    assert!(second.http.is_none());
    assert_eq!(second.consecutive_failures, 2);
}
