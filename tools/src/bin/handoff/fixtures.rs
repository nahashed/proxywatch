use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use ring::digest::{SHA256, digest};
use serde_json::json;

use super::{BOOT, DIRECT, HYSTERIA, UPSTREAM, XRAY, listen, run, wait_for};

const UPSTREAM_CONFIG: &str = "/tmp/handoff-upstream.json";
static REQUESTS: LazyLock<Mutex<BTreeMap<(u16, String), usize>>> = LazyLock::new(Mutex::default);

pub fn requests(port: u16, path: &str) -> usize {
    *REQUESTS
        .lock()
        .unwrap()
        .get(&(port, path.to_owned()))
        .unwrap_or(&0)
}

pub fn clear_requests() {
    REQUESTS.lock().unwrap().clear();
}

fn handle_request(mut client: TcpStream, port: u16, profile: &[u8]) -> Result<()> {
    // Busy-client scenarios deliberately hold tunnels open while the wizard runs.
    client.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(&client);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut request = line.split_whitespace();
    ensure!(request.next() == Some("GET"), "expected a fixture GET");
    let path = request.next().context("missing request target")?.to_owned();
    loop {
        line.clear();
        ensure!(
            reader.read_line(&mut line)? > 0,
            "incomplete fixture request"
        );
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    *REQUESTS
        .lock()
        .unwrap()
        .entry((port, path.clone()))
        .or_default() += 1;
    let body: &[u8] = if path == "/sub" {
        profile
    } else if port == UPSTREAM {
        b"upstream"
    } else {
        b"direct"
    };
    write!(
        client,
        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )?;
    client.write_all(body)?;
    Ok(())
}

pub struct Fixtures {
    stopping: Arc<AtomicBool>,
    servers: Vec<JoinHandle<()>>,
}

impl Fixtures {
    pub fn start() -> Result<Self> {
        fs::create_dir_all(BOOT)?;
        let cert = format!("{BOOT}/cert.crt");
        let key = format!("{BOOT}/cert.key");
        if !Path::new(&cert).exists() {
            run(&[
                XRAY,
                "tls",
                "cert",
                "-domain=localhost",
                &format!("-file={BOOT}/cert"),
            ])?;
        }
        let pem = fs::read_to_string(&cert)?;
        let der = STANDARD.decode(
            pem.lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<String>(),
        )?;
        let pin: String = digest(&SHA256, &der)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let profile: Arc<[u8]> = serde_json::to_vec(&json!({"proxies":[{
            "name":"local fixture","type":"hysteria2","server":"127.0.0.1","port":HYSTERIA,
            "password":"fixture-only","sni":"localhost","alpn":["h3"],"fingerprint":pin,
            "client-fingerprint":"chrome"
        }]}))?
        .into();
        fs::write(
            UPSTREAM_CONFIG,
            serde_json::to_vec(&json!({
                "inbounds":[{"listen":"127.0.0.1","port":HYSTERIA,"protocol":"hysteria",
                    "settings":{"version":2,"users":[{"auth":"fixture-only"}]},
                    "streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2},
                        "tlsSettings":{"alpn":["h3"],"certificates":[{"certificateFile":cert,"keyFile":key}]}}
                }],
                "outbounds":[{"protocol":"freedom","settings":{"redirect":format!("127.0.0.1:{UPSTREAM}"),
                    "finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":UPSTREAM.to_string()}]}}]
            }))?,
        )?;
        let mut fixtures = Self {
            stopping: Arc::default(),
            servers: Vec::new(),
        };
        for port in [DIRECT, UPSTREAM] {
            fixtures.add_server(listen(port)?, port, profile.clone())?;
        }
        Ok(fixtures)
    }

    fn add_server(&mut self, socket: TcpListener, port: u16, profile: Arc<[u8]>) -> Result<()> {
        socket.set_nonblocking(true)?;
        let stopping = self.stopping.clone();
        self.servers.push(thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                match socket.accept() {
                    Ok((client, _)) => {
                        let profile = profile.clone();
                        thread::spawn(move || {
                            // Xray can close a probe or tunnel before sending an HTTP request.
                            let _ = handle_request(client, port, &profile);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => {
                        eprintln!("Fixture listener on {port}: {e}");
                        break;
                    }
                }
            }
        }));
        Ok(())
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        for server in self.servers.drain(..) {
            let _ = server.join();
        }
    }
}

fn udp_listener_ready() -> Result<bool> {
    for table in ["/proc/net/udp", "/proc/net/udp6"] {
        let sockets = fs::read_to_string(table)?;
        for row in sockets.lines().skip(1) {
            let local = row
                .split_whitespace()
                .nth(1)
                .context("missing UDP local address")?;
            let (_, port) = local
                .rsplit_once(':')
                .context("malformed UDP local address")?;
            if u16::from_str_radix(port, 16)? == HYSTERIA {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub struct Upstream(Child);

impl Upstream {
    pub fn start() -> Result<Self> {
        let mut child = Self(
            Command::new(XRAY)
                .args(["run", "-config", UPSTREAM_CONFIG])
                .spawn()?,
        );
        wait_for("the Hysteria2 fixture to listen", 15, || {
            ensure!(
                child.0.try_wait()?.is_none(),
                "Hysteria2 fixture exited before opening its port"
            );
            udp_listener_ready()
        })?;
        Ok(child)
    }

    pub fn stop(&mut self) -> Result<()> {
        if self.0.try_wait()?.is_none() {
            kill(Pid::from_raw(self.0.id() as i32), Signal::SIGTERM)?;
            wait_for("the Hysteria2 fixture to stop", 5, || {
                Ok(self.0.try_wait()?.is_some())
            })?;
        }
        Ok(())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if self.stop().is_err() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub fn serve_boot() -> Result<()> {
    let _fixtures = Fixtures::start()?;
    let mut upstream = Upstream::start()?;
    run(&["systemd-notify", "--ready"])?;
    ensure!(upstream.0.wait()?.success(), "Xray boot fixture failed");
    Ok(())
}
