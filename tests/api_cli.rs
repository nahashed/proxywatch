use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::net::UnixListener,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const WAIT: Duration = Duration::from_secs(8);

fn cli(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_proxywatch"));
    command
        .arg("--directory")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
fn control_commands_and_live_events_use_the_saved_socket() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("settings.json"),
        br#"{"subscription_url":"https://example.invalid/canary","language":"en"}"#,
    )?;
    let server = UnixListener::bind(dir.path().join("api.sock"))?;
    server.set_nonblocking(true)?;
    for (args, expected, payload) in [
        (
            &["select", "A B", "--persist"][..],
            "POST /v1/route",
            json!({"node":"A B","persist":true}),
        ),
        (
            &["select", "auto"][..],
            "POST /v1/route",
            json!({"node":"auto","persist":false}),
        ),
        (
            &["select", "A B", "--keep-sessions"][..],
            "POST /v1/route",
            json!({"node":"A B","persist":false,"sessions":"keep"}),
        ),
        (
            &["select", "A B", "--close-sessions", "--persist"][..],
            "POST /v1/route",
            json!({"node":"A B","persist":true,"sessions":"close"}),
        ),
        (
            &["select", "busy", "--persist"][..],
            "POST /v1/route",
            json!({"node":"busy","persist":true}),
        ),
        (
            &["select", "conflict"][..],
            "POST /v1/route",
            json!({"node":"conflict","persist":false}),
        ),
        (
            &[
                "paths",
                "http://example.invalid/canary",
                "--bytes",
                "512",
                "--repeat",
                "2",
                "--direct",
                "--json",
            ][..],
            "POST /v1/paths",
            json!({"url":"http://example.invalid/canary","bytes":512,"repeat":2,"direct":true}),
        ),
        (
            &["paths", "http://example.invalid/canary"][..],
            "POST /v1/paths",
            json!({"url":"http://example.invalid/canary","bytes":262144,"repeat":1,"direct":false}),
        ),
        (&["refresh"][..], "POST /v1/refresh", json!({})),
        (&["events"][..], "GET /v1/events", Value::Null),
    ] {
        let mut process = cli(dir.path(), args).spawn()?;
        let start = Instant::now();
        let mut socket = loop {
            match server.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                        && start.elapsed() < WAIT =>
                {
                    assert!(process.try_wait()?.is_none());
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    let _ = process.kill();
                    let _ = process.wait();
                    return Err(error.into());
                }
            }
        };
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(WAIT))?;
        let mut reader = BufReader::new(&socket);
        let mut first = String::new();
        reader.read_line(&mut first)?;
        assert!(first.starts_with(expected));
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse::<usize>()?;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        if expected.starts_with("POST") {
            assert_eq!(serde_json::from_slice::<Value>(&body)?, payload);
            let (status, reply) = if expected == "POST /v1/paths" {
                (
                    "200 OK",
                    r#"{"schema_version":1,"results":[{"path":"node","index":3,"attempt":1,"ttfb_ms":10,"total_ms":50,"bytes":512,"kilobytes_per_second":10.24,"result":"ok","detail":"canary"}]}"#,
                )
            } else if payload["node"] == "busy" {
                (
                    "409 Conflict",
                    r#"{"schema_version":1,"error":"sessions_choice_required","active_sessions":7,"choices":["keep","close"],"detail":"canary"}"#,
                )
            } else if payload["node"] == "conflict" {
                (
                    "409 Conflict",
                    r#"{"schema_version":1,"error":"conflicting_pins","detail":"canary"}"#,
                )
            } else {
                ("200 OK", r#"{"schema_version":1,"ok":true}"#)
            };
            write!(
                socket,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            )?;
        } else {
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: connected\n\ndata: {\"type\":\"route.switched\"}\n\n")?;
            let stdout = process.stdout.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            thread::spawn(move || {
                let _ = tx.send(BufReader::new(stdout).lines().next());
            });
            let line = rx.recv_timeout(WAIT)?.unwrap()?;
            assert_eq!(
                serde_json::from_str::<Value>(&line)?,
                json!({"type":"route.switched"})
            );
            assert!(process.try_wait()?.is_none());
        }
        drop(socket);
        let output = process.wait_with_output()?;
        if payload["node"] == "conflict" {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let error = String::from_utf8(output.stderr)?;
            assert!(error.contains("different node"));
            assert!(!error.contains("canary"));
            continue;
        }
        if payload["node"] == "busy" {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr)?,
                json!({"error":"sessions_choice_required","active_sessions":7,"choices":["keep","close"]})
            );
            continue;
        }
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        if expected == "POST /v1/paths" {
            let content = std::str::from_utf8(&output.stdout)?;
            assert!(!content.contains("canary"));
            if !args.contains(&"--json") {
                assert!(
                    content.contains("Node 3")
                        && content.contains("10.24")
                        && content.contains("Success")
                );
                continue;
            }
        }
        if expected.starts_with("POST") {
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout)?["schema_version"],
                1
            );
        }
    }
    Ok(())
}

#[test]
fn help_and_failures_are_localized_without_echoing_input() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (locale, word) in [("en", "automatic"), ("ru", "автоматическое")] {
        let config = json!({"subscription_url":"https://example.invalid/canary","language":locale,"api":{"listen":null}});
        fs::write(
            dir.path().join("settings.json"),
            serde_json::to_vec(&config)?,
        )?;
        for topic in ["select", "refresh", "events", "paths"] {
            let output = cli(dir.path(), &["help", topic]).output()?;
            assert!(output.status.success());
            let stdout = String::from_utf8(output.stdout)?;
            assert!(stdout.contains(topic));
            if topic == "paths" {
                assert!(stdout.contains("--direct") && stdout.contains("--json"));
                assert!(stdout.contains(if locale == "ru" {
                    "IP сервера"
                } else {
                    "server IP"
                }));
            }
            if topic == "select" {
                assert!(stdout.contains(word) && stdout.contains("--persist"));
                assert!(stdout.contains("--keep-sessions") && stdout.contains("--close-sessions"));
            }
        }
        let invalid = cli(
            dir.path(),
            &["select", "canary", "--keep-sessions", "--close-sessions"],
        )
        .output()?;
        assert_eq!(invalid.status.code(), Some(2));
        assert!(!String::from_utf8(invalid.stderr)?.contains("canary"));
        let error = cli(dir.path(), &["select", "canary"]).output()?;
        assert_eq!(error.status.code(), Some(1));
        assert!(error.stdout.is_empty());
        assert!(!String::from_utf8(error.stderr)?.contains("canary"));
    }
    Ok(())
}
