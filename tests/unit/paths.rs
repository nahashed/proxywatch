use super::*;
use crate::{api::Server, monitor::control::Control, storage::Paths};
use anyhow::Result;
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};

#[test]
fn paths_reject_unsafe_or_unbounded_requests() -> Result<()> {
    let settings = Settings::default();
    for body in [
        json!({"url":"file:///canary"}),
        json!({"url":"https://canary@example.invalid"}),
        json!({"url":"https://example.invalid","bytes":0}),
        json!({"url":"https://example.invalid","bytes":67108865}),
        json!({"url":"https://example.invalid","repeat":11}),
        json!({"url":"https://example.invalid","repeat":0}),
        json!({"url":"https://example.invalid","direct":"true"}),
        json!({"url":"https://example.invalid","other":true}),
    ] {
        let (reply, mut response) = tokio::sync::oneshot::channel();
        let command = Command {
            path: "/v1/paths".into(),
            body,
            reply,
        };
        assert!(Scan::prepare(command, &settings, &State::default(), &[]).is_none());
        let (status, value) = response.try_recv()?;
        assert_eq!(status, 400);
        assert!(!value.to_string().contains("canary"));
    }
    for url in [
        "http://127.0.0.1",
        "http://[::ffff:7f00:1]",
        "http://[::1]",
        "http://169.254.169.254",
    ] {
        assert!(direct_client(&settings, url).is_none());
    }
    Ok(())
}

#[test]
fn paths_require_consent_and_keep_inventory_indices() -> Result<()> {
    let mut settings: Settings = serde_json::from_value(json!({
        "direct_bypass":{"mode":"fragment"},
        "excluded_nodes":["A"]
    }))?;
    let nodes = ["canary", "A", "B"].map(|name| Node {
        name: name.into(),
        outbound: Value::Null,
    });
    let mut state = State::default();
    state.nodes.entry("B".into()).or_default().retry_at = Some(u64::MAX);
    state.nodes.entry("C".into()).or_default();
    let (wake, _) = mpsc::sync_channel(1);
    for direct in [false, true] {
        let (reply, mut response) = tokio::sync::oneshot::channel();
        let mut body = json!({"url":"http://127.0.0.1/canary"});
        if direct {
            body["direct"] = json!(true);
            settings.fixed_node = Some("canary".into());
        }
        let command = Command {
            path: "/v1/paths".into(),
            body,
            reply,
        };
        let scan = Scan::prepare(command, &settings, &state, &nodes).unwrap();
        assert!(
            scan.poll(&settings, &state, &nodes, &Pool::default(), &wake)
                .is_none()
        );
        let (status, value) = response.try_recv()?;
        assert_eq!(status, 200);
        assert!(!value.to_string().contains("canary"));
        let rows = value["results"].as_array().unwrap();
        if direct {
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0]["index"], 4);
            assert_eq!(rows[1]["path"], "direct");
            assert_eq!(rows[2]["path"], "fragment");
            assert!(rows.iter().all(|row| row["result"] == "unavailable"));
        } else {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["index"], 2);
            assert_eq!(rows[0]["result"], "backoff");
            assert_eq!(rows[1]["index"], 4);
            assert!(rows.iter().all(|row| row["path"] == "node"));
        }
    }
    Ok(())
}

#[test]
fn paths_api_measures_first_body_byte_and_never_follows_redirects() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let mut settings = Settings::default();
    settings.routing.direct.push("127.0.0.1/32".into());
    let mut state = State::default();
    let (wake, receiver) = mpsc::sync_channel(1);
    let server = Server::start(&paths, &settings, wake.clone())?;
    let target = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/canary", target.local_addr()?);
    let socket = temp.path().join("api.sock");
    let client = thread::spawn(move || {
        Client::builder()
            .unix_socket(socket)
            .no_proxy()
            .build()?
            .post("http://localhost/v1/paths")
            .json(&json!({"url":url,"bytes":4,"repeat":2,"direct":true}))
            .send()?
            .error_for_status()?
            .json::<Value>()
    });
    let timeout = Duration::from_secs(5);
    receiver.recv_timeout(timeout)?;
    let mut control = Control::default();
    control.command(
        server.try_command().unwrap(),
        &paths,
        &mut settings,
        &mut state,
        &[],
    );
    let pool = Pool::default();
    let mut poll = || control.measure_paths(&settings, &pool, &[], &state, &wake);
    poll();
    let responder = thread::spawn(move || -> Result<()> {
        for redirect in [false, true] {
            let (mut stream, _) = target.accept()?;
            stream.set_read_timeout(Some(timeout))?;
            for line in BufReader::new(&stream).lines() {
                if line?.is_empty() {
                    break;
                }
            }
            if redirect {
                stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n",
                )?;
            } else {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n")?;
                thread::sleep(Duration::from_millis(25));
                stream.write_all(b"a")?;
                thread::sleep(Duration::from_millis(25));
                stream.write_all(b"bcdefgh")?;
            }
        }
        Ok(())
    });
    for _ in 0..2 {
        receiver.recv_timeout(timeout)?;
        poll();
    }
    responder.join().unwrap()?;
    let value = client.join().unwrap()?;
    assert!(!value.to_string().contains("canary"));
    assert_eq!(value["schema_version"], 1);
    let rows = value["results"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["result"], "ok");
    assert_eq!(rows[0]["bytes"], 4);
    assert!(rows[0]["ttfb_ms"].as_u64().unwrap() >= 20);
    assert!(rows[0]["total_ms"].as_u64().unwrap() >= 40);
    assert!(rows[0]["kilobytes_per_second"].as_f64().unwrap() > 0.0);
    assert_eq!(rows[1]["attempt"], 2);
    assert_eq!(rows[1]["result"], "failed");
    assert!(rows[1]["kilobytes_per_second"].is_null());
    Ok(())
}

#[test]
fn paths_skip_service_only_nodes_and_preserve_api_indices() {
    let nodes = ["A", "B"].map(|name| Node {
        name: name.into(),
        outbound: Value::Null,
    });
    let mut settings = Settings::default();
    settings.node_filter.include.push("b".into());
    let (reply, _receiver) = tokio::sync::oneshot::channel();
    let command = Command {
        path: "/v1/paths".into(),
        body: json!({"url":"https://example.invalid"}),
        reply,
    };
    let scan = Scan::prepare(command, &settings, &State::default(), &nodes).unwrap();
    assert_eq!(scan.targets.len(), 1);
    assert_eq!(scan.targets[0].node, Some((2, "B".into())));
}
