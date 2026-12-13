use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};

#[path = "fixtures.rs"]
mod fixtures;
pub use fixtures::{Fixtures, Upstream, clear_requests, requests, serve_boot};

pub const APP: &str = "/usr/local/bin/proxywatch";
pub const XRAY: &str = "/usr/local/bin/xray";
pub const SETTINGS: &str = "/root/.config/proxywatch";
pub const CONFIG: &str = "/usr/local/etc/xray/config.json";
pub const UNIT: &str = "/etc/systemd/system/xray.service";
pub const BOOT: &str = "/var/lib/proxywatch-handoff-test";
pub const TARGET: &str = "http://127.0.0.1:18109/health";
pub const DIRECT: u16 = 18109;
pub const UPSTREAM: u16 = 18110;
const HYSTERIA: u16 = 28443;
// Reverse the defaults to detect accidentally swapping protocols during handover.
pub const HTTP_PORT: u16 = 10808;
pub const SOCKS_PORT: u16 = 10809;

fn output(args: &[&str], timeout: u8) -> Result<Output> {
    let result = Command::new("timeout")
        .args(["--kill-after=2s", &format!("{timeout}s")])
        .args(args)
        .output()
        .with_context(|| format!("running {}", args.join(" ")))?;
    ensure!(
        !matches!(result.status.code(), Some(124 | 137)),
        "{} timed out after {timeout} seconds",
        args.join(" ")
    );
    Ok(result)
}

pub fn run(args: &[&str]) -> Result<String> {
    let output = output(args, 25)?;
    ensure!(
        output.status.success(),
        "{} returned {}: {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn status(args: &[&str]) -> Result<ExitStatus> {
    Ok(output(args, 5)?.status)
}

pub fn property_of(unit: &str, key: &str) -> Result<String> {
    run(&["systemctl", "show", "--property", key, "--value", unit])
}

fn service_cmd<'a>(user: bool, action: &'a str, unit: &'a str) -> Vec<&'a str> {
    let mut args = vec!["systemctl"];
    if user {
        args.push("--user");
    }
    args.extend([action, unit]);
    args
}

pub fn enabled(unit: &str, user: bool) -> Result<String> {
    let result = output(&service_cmd(user, "is-enabled", unit), 5)?;
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

pub fn active(unit: &str, user: bool) -> Result<bool> {
    Ok(status(&service_cmd(user, "is-active", unit))?.success())
}

pub fn wait_for(
    label: &str,
    seconds: u64,
    mut predicate: impl FnMut() -> Result<bool>,
) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        if predicate()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("Timed out waiting for {label}")
}

fn address(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

pub fn connect(port: u16) -> Result<TcpStream> {
    let timeout = Duration::from_secs(2);
    let stream = TcpStream::connect_timeout(&address(port), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

pub fn listen(port: u16) -> Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&address(port).into())?;
    socket.listen(16)?;
    Ok(socket.into())
}

pub fn connect_socks(client: &mut TcpStream) -> Result<()> {
    client.write_all(&[5, 1, 0])?;
    let mut auth = [0; 2];
    client.read_exact(&mut auth)?;
    ensure!(auth == [5, 0], "SOCKS5 authentication failed");
    let [high, low] = DIRECT.to_be_bytes();
    client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])?;
    let mut reply = [0; 10];
    client.read_exact(&mut reply)?;
    ensure!(
        reply[..4] == [5, 0, 0, 1],
        "SOCKS5 connection failed: {reply:?}"
    );
    Ok(())
}

fn read_http_headers(reader: &mut BufReader<&mut TcpStream>) -> Result<Option<usize>> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    ensure!(
        line.split_whitespace().nth(1) == Some("200"),
        "unexpected HTTP response: {line}"
    );
    let mut length = None;
    loop {
        line.clear();
        ensure!(
            reader.read_line(&mut line)? > 0,
            "unexpected EOF in HTTP headers"
        );
        if line == "\r\n" || line == "\n" {
            return Ok(length);
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Content-Length")
        {
            length = Some(value.trim().parse()?);
        }
    }
}

pub fn connect_http_tunnel(client: &mut TcpStream) -> Result<()> {
    write!(
        client,
        "CONNECT 127.0.0.1:{DIRECT} HTTP/1.1\r\nHost: 127.0.0.1:{DIRECT}\r\n\r\n"
    )?;
    read_http_headers(&mut BufReader::new(client))?;
    Ok(())
}

fn read_body(client: &mut TcpStream) -> Result<String> {
    let mut reader = BufReader::new(client);
    let length = read_http_headers(&mut reader)?.context("missing local fixture content length")?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(String::from_utf8(body)?)
}

pub fn check_live_connection(client: &mut TcpStream) -> Result<()> {
    client.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
    ensure!(
        read_body(client)? == "direct",
        "existing client lost its original route"
    );
    Ok(())
}

fn verify_port(socks: bool, port: u16, expected: &str) -> Result<()> {
    let protocol = if socks { "SOCKS5" } else { "HTTP" };
    wait_for(
        &format!("{protocol} port {port} to serve {expected}"),
        15,
        || {
            let request = || -> Result<String> {
                let mut client = connect(port)?;
                let target = if socks {
                    connect_socks(&mut client)?;
                    "/health"
                } else {
                    TARGET
                };
                write!(
                    client,
                    "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{DIRECT}\r\nConnection: close\r\n\r\n"
                )?;
                read_body(&mut client)
            };
            Ok(request().is_ok_and(|body| body == expected))
        },
    )
}

pub fn verify_traffic(expected: &str, http: u16, socks: u16) -> Result<()> {
    verify_port(false, http, expected)?;
    verify_port(true, socks, expected)
}

#[derive(Default)]
pub struct Legacy<'a> {
    pub extra: bool,
    pub foreign: bool,
    pub restart_condition: Option<&'a str>,
    pub http_only: bool,
    pub http_timeout: Option<u32>,
}

pub fn start_legacy(options: Legacy<'_>) -> Result<()> {
    let inbound = |protocol: &str, port: u16| {
        let settings = match (protocol, options.http_timeout) {
            ("socks", _) => json!({"auth":"noauth", "udp":false}),
            ("http", Some(timeout)) => json!({"timeout":timeout}),
            _ => json!({}),
        };
        json!({"listen":"127.0.0.1","protocol":protocol,"port":port,"settings":settings})
    };
    let mut inputs = Vec::new();
    if !options.http_only {
        inputs.push(inbound("socks", SOCKS_PORT));
    }
    if !options.foreign {
        inputs.push(inbound("http", HTTP_PORT));
    }
    if options.extra {
        inputs.push(inbound("http", 10910));
    }
    fs::create_dir_all(Path::new(CONFIG).parent().unwrap())?;
    fs::write(
        CONFIG,
        serde_json::to_vec(&json!({
            "inbounds":inputs, "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
                {"action":"allow", "ip":["127.0.0.1/32"],"port":DIRECT.to_string()}
            ]}}]
        }))?,
    )?;
    let condition = options
        .restart_condition
        .map(|path| format!("ConditionPathExists={path}\n"))
        .unwrap_or_default();
    fs::write(
        UNIT,
        format!(
            "[Unit]\nDescription=Isolated Xray proxy\n{condition}[Service]\nUser=nobody\nExecStart={XRAY} run -config {CONFIG}\n[Install]\nWantedBy=multi-user.target\n"
        ),
    )?;
    run(&["systemctl", "daemon-reload"])?;
    run(&["systemctl", "enable", "--now", "xray.service"])?;
    let process = Path::new("/proc").join(property_of("xray.service", "MainPID")?);
    let exe = fs::metadata(process.join("exe"))?;
    let reference = fs::metadata(XRAY)?;
    ensure!(
        (exe.dev(), exe.ino()) == (reference.dev(), reference.ino()),
        "unexpected xray.service executable"
    );
    ensure!(
        fs::metadata(&process)?.uid() == run(&["id", "-u", "nobody"])?.parse::<u32>()?,
        "incorrect Xray process owner"
    );
    ensure!(
        fs::read_dir(process.join("fd"))?
            .next()
            .transpose()?
            .is_some(),
        "Xray has no visible descriptors"
    );
    if options.http_only {
        verify_port(false, HTTP_PORT, "direct")?;
        drop(listen(SOCKS_PORT)?);
    } else if options.foreign {
        verify_port(true, SOCKS_PORT, "direct")?;
    } else {
        verify_traffic("direct", HTTP_PORT, SOCKS_PORT)?;
    }
    Ok(())
}

pub fn reset() -> Result<()> {
    for (unit, user) in [("proxywatch.service", true), ("xray.service", false)] {
        let mut args = service_cmd(user, "disable", unit);
        args.insert(args.len() - 1, "--now");
        output(&args, 20)?;
        output(&service_cmd(user, "reset-failed", unit), 5)?;
    }
    if Path::new(SETTINGS).exists() {
        fs::remove_dir_all(SETTINGS)?;
    }
    Ok(())
}

pub struct PackagedSystemUnit;

impl PackagedSystemUnit {
    const PATH: &'static str = "/usr/local/lib/systemd/system/proxywatch.service";

    pub fn install() -> Result<Self> {
        run(&[
            "install",
            "-Dm644",
            "/fixture/proxywatch-system.service",
            Self::PATH,
        ])?;
        run(&["systemctl", "daemon-reload"])?;
        Ok(Self)
    }
}

impl Drop for PackagedSystemUnit {
    fn drop(&mut self) {
        let cleanup = || -> Result<()> {
            run(&["systemctl", "disable", "--now", "proxywatch.service"])?;
            fs::remove_file(Self::PATH)?;
            run(&["systemctl", "daemon-reload"])?;
            Ok(())
        };
        if let Err(error) = cleanup() {
            eprintln!("Could not clean up the packaged system service: {error:#}");
        }
    }
}

pub struct UserManager;

impl UserManager {
    pub fn stop() -> Result<Self> {
        run(&["systemctl", "stop", "user@0.service"])?;
        Ok(Self)
    }
}

impl Drop for UserManager {
    fn drop(&mut self) {
        if let Err(error) = run(&["systemctl", "start", "user@0.service"]) {
            eprintln!("Could not restore the test user manager: {error:#}");
        }
    }
}
