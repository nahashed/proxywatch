use super::*;
use crate::storage::{Paths, ProxyAuth};
use reqwest::{blocking::Client, redirect::Policy};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

fn fixture(url: &str) -> Settings {
    Settings {
        instance_name: "Test".into(),
        subscription_url: "https://feed.invalid/private-canary".into(),
        timeout_seconds: 2,
        webhooks: vec![Webhook {
            url: url.into(),
            secret: "secret-canary".into(),
            events: vec![],
            route: Route::Direct,
        }],
        ..Default::default()
    }
}

#[test]
fn validates_destinations_filters_and_secrets_without_echoing_input() -> Result<()> {
    let default: Webhook =
        serde_json::from_value(json!({"url":"https://example.invalid/hook","secret":"sample"}))?;
    assert!(default.route == Route::Direct && default.events.is_empty());
    for url in [
        "https://example.invalid/private?key=a",
        "http://127.0.0.1:8000",
        "http://[::1]/hook",
        "http://localhost",
    ] {
        validate(&fixture(url))?;
    }
    for url in [
        "file:///private-canary",
        "http://example.invalid/private-canary",
        "http://localhost.example.invalid/private-canary",
        "https://user:private-canary@example.invalid",
        "https://example.invalid/#private-canary",
        "https://example.invalid:0/private-canary",
    ] {
        assert!(
            !validate(&fixture(url))
                .unwrap_err()
                .to_string()
                .contains("private-canary")
        );
    }
    let mut settings = fixture("https://example.invalid/hook");
    for events in [
        vec!["node.updated".into()],
        vec!["node.up".into(), "node.up".into()],
    ] {
        settings.webhooks[0].events = events;
        assert!(validate(&settings).is_err());
    }
    settings.webhooks[0].events = EVENTS.iter().map(|s| s.to_string()).collect();
    validate(&settings)?;
    settings.webhooks.push(settings.webhooks[0].clone());
    assert!(validate(&settings).is_err());
    settings.webhooks.pop();
    settings.webhooks[0].secret = "  ".into();
    assert!(validate(&settings).is_err());
    Ok(())
}

#[test]
fn events_publish_route_node_and_service_changes_without_private_panel_data() {
    let settings = fixture("https://example.invalid/hook");
    let mut entry = Event {
        at: 123,
        kind: "switch".into(),
        from: Some("A".into()),
        failure_stages: [("A".into(), crate::storage::FailureStage::Volume)].into(),
        to: Some("B".into()),
        changes: vec![
            ("A".into(), false),
            ("B".into(), true),
            ("https://feed.invalid/private-canary".into(), true),
        ],
        ..Default::default()
    };
    let events = from_history(&settings, &entry);
    assert_eq!(events.len(), 3);
    for (e, kind) in events
        .iter()
        .zip(["route.switched", "node.down", "node.up"])
    {
        assert_eq!(e["type"], kind);
        assert_eq!(e["at"], 123);
        assert_eq!(e["instance"], "Test");
        assert!(uuid::Uuid::parse_str(e["id"].as_str().unwrap()).is_ok());
        assert!(!e.to_string().contains("private-canary"));
    }
    assert_ne!(events[0]["id"], events[1]["id"]);
    assert_eq!(events[1]["data"]["node"], "A");
    assert_eq!(events[1]["data"]["failure_stage"], "volume");
    assert!(events[2]["data"].get("failure_stage").is_none());
    entry.changes.clear();
    entry.kind = "service_route".into();
    entry.service = Some("Example".into());
    entry.to = None;
    assert_eq!(from_history(&settings, &entry)[0]["type"], "service.outage");
    entry.service_direct = true;
    let changed = from_history(&settings, &entry);
    assert_eq!(changed[0]["type"], "service.route.switched");
    assert_eq!(changed[0]["data"]["direct"], true);
    entry.service_direct = false;
    entry.service_was_direct = true;
    entry.service_direct_bypass = true;
    let changed = from_history(&settings, &entry);
    assert_eq!(changed[0]["type"], "service.route.switched");
    assert_eq!(changed[0]["data"]["direct_bypass"], true);
    assert_eq!(changed[0]["data"]["was_direct"], true);
    entry.service_was_direct = false;
    entry.service_direct_bypass = false;
    entry.service_was_direct_bypass = true;
    let changed = from_history(&settings, &entry);
    assert_eq!(changed[0]["type"], "service.outage");
    assert_eq!(changed[0]["data"]["was_direct_bypass"], true);
    entry.subscription = Some(crate::subscription::Metadata {
        used_bytes: Some(100),
        announce: Some("private-canary".into()),
        support_url: Some("https://help.invalid/private-canary".into()),
        profile_web_page_url: Some("https://account.invalid/private-canary".into()),
        ..Default::default()
    });
    for kind in ["updated", "quota", "rejected", "expiring", "notice"] {
        entry.kind = format!("subscription_{kind}");
        let events = from_history(&settings, &entry);
        assert_eq!(events[0]["type"], format!("subscription.{kind}"));
        assert_eq!(events[0]["data"]["used_bytes"], 100);
        assert!(!events[0].to_string().contains("private-canary"));
    }
}

#[test]
fn endpoint_changes_detect_ipv6_added_and_removed_listeners_and_authentication() -> Result<()> {
    let mut settings = Settings::default();
    let mut last = vec![];
    assert!(endpoints(&settings, &mut last, 1, None).is_empty());
    assert_eq!(last.len(), 2);
    settings.listen_address = "::1".parse()?;
    settings.socks_port = None;
    settings.mixed_port = Some(8000);
    let changed = endpoints(&settings, &mut last, 2, None);
    assert_eq!(changed.len(), 3);
    assert_eq!(changed[0]["type"], "endpoint.changed");
    assert_eq!(changed[0]["data"]["old"], "127.0.0.1:10809");
    assert_eq!(changed[0]["data"]["new"], "[::1]:10809");
    assert!(changed[1]["data"]["new"].is_null());
    assert!(changed[2]["data"]["old"].is_null());
    assert_eq!(changed[2]["data"]["new"], "[::1]:8000");
    assert!(endpoints(&settings, &mut last, 3, None).is_empty());
    settings.proxy_auth = Some(ProxyAuth {
        username: "private-canary".into(),
        password: "secret-canary".into(),
    });
    let changed = endpoints(&settings, &mut last, 4, None);
    assert_eq!(changed.len(), 2);
    assert!(changed.iter().all(|e| e["data"]["auth_required"] == true));
    assert!(!json!([changed, last]).to_string().contains("canary"));
    Ok(())
}

#[test]
fn bounded_queue_filters_events_and_removes_stale_destinations() {
    let mut settings = fixture("https://example.invalid/hook");
    settings.webhooks[0].events = vec!["node.up".into()];
    let mut queue = Queue::default();
    queue.enqueue(&settings, &event(&settings, "node.down", 1, json!({})));
    queue.enqueue(
        &settings,
        &event(&settings, "node.up", 2, json!({"node":"a".repeat(8193)})),
    );
    assert_eq!(queue.len(), 0);
    for at in 1..=513 {
        queue.enqueue(
            &settings,
            &event(&settings, "node.up", at, json!({"node":"A"})),
        );
    }
    assert_eq!(queue.len(), 512);
    assert_eq!(queue.deadline(), Some(2));
    settings.webhooks[0].events = vec!["node.down".into()];
    queue.reconcile(&settings, 514);
    assert_eq!(queue.len(), 0);
    let down = event(&settings, "node.down", 515, json!({"node":"A"}));
    queue.enqueue(&settings, &down);
    settings.webhooks[0].url = "https://other.invalid/hook".into();
    queue.reconcile(&settings, 516);
    assert_eq!(queue.len(), 0);
    queue.enqueue(&settings, &down);
    settings.webhooks[0].route = Route::Proxy;
    queue.reconcile(&settings, 516);
    assert_eq!(queue.len(), 0);
    queue.enqueue(&settings, &down);
    queue.reconcile(&settings, 515 + 86400);
    assert_eq!(queue.deadline(), None);
}

struct Request {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn receiver(listener: TcpListener, response: String) -> thread::JoinHandle<Result<Request>> {
    thread::spawn(move || {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        };
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut reader = BufReader::new(&socket);
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(": ") {
                headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let mut body = vec![0; headers["content-length"].parse()?];
        reader.read_exact(&mut body)?;
        write!(
            socket,
            "HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        Ok(Request { headers, body })
    })
}

#[test]
fn signed_retries_survive_sqlite_restart_with_same_id_and_fresh_timestamp_and_secret() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut settings = fixture(&format!("http://{}/private-canary", listener.local_addr()?));
    let event = event(&settings, "node.up", 100, json!({"node":"A"}));
    let mut state = paths.load_state()?;
    state.webhooks.enqueue(&settings, &event);
    for (at, status) in [(100, "503 Unavailable"), (160, "204 No Content")] {
        let received = receiver(listener.try_clone()?, status.into());
        state.webhooks.deliver_one(&settings, None, at);
        let request = received.join().unwrap()?;
        assert_eq!(request.body, serde_json::to_vec(&event)?);
        assert_eq!(request.headers["x-proxywatch-event"], "node.up");
        assert_eq!(
            request.headers["x-proxywatch-delivery"],
            event["id"].as_str().unwrap()
        );
        let key = ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            settings.webhooks[0].secret.as_bytes(),
        );
        let signature = ring::hmac::sign(&key, format!("{at}.{event}").as_bytes());
        let hex = signature
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            request.headers["x-proxywatch-signature"],
            format!("t={at},v1={hex}")
        );
        if at == 100 {
            assert_eq!(state.webhooks.deadline(), Some(160));
            paths.save_state(&mut state)?;
            state = paths.load_state()?;
            assert!(!serde_json::to_string(&state.webhooks)?.contains("canary"));
            settings.webhooks[0].secret = "new-secret".into();
        }
    }
    assert_eq!(state.webhooks.len(), 0);
    Ok(())
}

#[test]
fn proxy_never_falls_back_to_direct_and_both_routes_refuse_redirects() -> Result<()> {
    let trap = TcpListener::bind("127.0.0.1:0")?;
    trap.set_nonblocking(true)?;
    let location = format!("http://{}/private", trap.local_addr()?);
    let mut settings = fixture(&location);
    settings.webhooks[0].route = Route::Proxy;
    let mut queue = Queue::default();
    queue.enqueue(&settings, &event(&settings, "route.outage", 100, json!({})));
    for (now, delay) in [
        (100, 60),
        (160, 300),
        (460, 900),
        (1360, 3600),
        (4960, 3600),
    ] {
        queue.deliver_one(&settings, None, now);
        assert_eq!(queue.deadline(), Some(now + delay));
    }
    for direct in [true, false] {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/", server.local_addr()?);
        let mut settings = fixture(if direct { &url } else { &location });
        settings.webhooks[0].route = if direct { Route::Direct } else { Route::Proxy };
        let client = Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(&url)?)
            .redirect(Policy::none())
            .build()?;
        let mut queue = Queue::default();
        queue.enqueue(&settings, &event(&settings, "node.down", 1, json!({})));
        let received = receiver(server, format!("307 Redirect\r\nLocation: {location}"));
        queue.deliver_one(&settings, (!direct).then_some(&client), 1);
        received.join().unwrap()?;
        assert_eq!(queue.deadline(), Some(61));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[test]
fn temporary_handover_and_restoration_emit_even_when_ports_stay_the_same() -> Result<()> {
    let settings = Settings::default();
    let mut previous = vec![];
    let events = endpoints(&settings, &mut previous, 1, Some(false));
    assert_eq!(events.len(), 2);
    for e in events {
        assert_eq!(e["data"]["reason"], "handover");
        assert_eq!(e["data"]["temporary"], true);
        assert!(e["data"]["old"].is_null());
        assert!(e["data"]["new"].is_string());
    }
    assert!(previous.iter().all(|p| p["temporary"] == true));
    let mut restored = serde_json::from_str(&serde_json::to_string(&previous)?)?;
    let events = endpoints(&settings, &mut restored, 2, None);
    assert_eq!(events.len(), 2);
    for e in events {
        assert_eq!(e["data"]["reason"], "restored");
        assert_eq!(e["data"]["temporary"], false);
        assert_eq!(e["data"]["old"], e["data"]["new"]);
    }
    assert!(endpoints(&settings, &mut restored, 3, None).is_empty());
    Ok(())
}

#[test]
fn permanent_handover_emits_with_or_without_a_previous_snapshot() {
    let settings = Settings {
        socks_port: None,
        ..Default::default()
    };
    for mut previous in [vec![], current_endpoints(&settings)] {
        let events = endpoints(&settings, &mut previous, 1, Some(true));
        assert_eq!(events.len(), 1);
        let data = &events[0]["data"];
        assert_eq!(data["protocol"], "http");
        assert_eq!(data["temporary"], false);
        assert_eq!(data["reason"], "handover");
        assert!(endpoints(&settings, &mut previous, 2, None).is_empty());
    }
}
