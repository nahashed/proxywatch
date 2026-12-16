use super::{FailureStage, Measurement, Node, Paths, Probe, Settings};
use crate::{engine, single::Single};
use reqwest::blocking::Client;
use std::{
    collections::BTreeMap,
    io::Read,
    sync::Mutex,
    time::{Duration, Instant},
};

pub(super) fn verify_volume(
    client: &Client,
    url: &str,
    bytes: u64,
    min_kbps: Option<u64>,
    timeout: Duration,
) -> Probe<()> {
    let started = Instant::now();
    let response = client
        .get(url)
        .timeout(timeout)
        .send()
        .map_err(|_| FailureStage::Volume)?;
    if !response.status().is_success() {
        return Err(FailureStage::Volume);
    }
    let received = std::io::copy(&mut response.take(bytes), &mut std::io::sink())
        .map_err(|_| FailureStage::Volume)?;
    // Compare bits per second without rounding short transfers down to zero milliseconds.
    if received != bytes
        || min_kbps.is_some_and(|rate| {
            u128::from(received) * 8_000_000
                < started
                    .elapsed()
                    .as_nanos()
                    .saturating_mul(u128::from(rate))
        })
    {
        return Err(FailureStage::Volume);
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct VolumeSchedule(Mutex<BTreeMap<String, Instant>>);

impl VolumeSchedule {
    pub fn reset(&mut self) {
        self.0.get_mut().unwrap().clear();
    }

    fn verify(
        &self,
        session: &Session,
        check: &crate::storage::VolumeCheck,
        timeout: Duration,
    ) -> Probe<()> {
        let name = &session.node.name;
        if self
            .0
            .lock()
            .unwrap()
            .get(name)
            .is_some_and(|at| *at > Instant::now())
        {
            return Ok(());
        }
        verify_volume(
            &session.client,
            &check.url,
            check.bytes,
            check.min_kbps,
            timeout,
        )?;
        self.0.lock().unwrap().insert(
            name.clone(),
            Instant::now() + Duration::from_secs(check.interval_seconds),
        );
        Ok(())
    }
}

pub(super) struct Session {
    pub node: Node,
    pub client: Client,
}

impl Session {
    pub(super) fn start(single: &Single, node: &Node) -> Option<Self> {
        Some(Self {
            node: node.clone(),
            client: single.client(node)?,
        })
    }

    pub fn check(&self, settings: &Settings, volumes: &VolumeSchedule) -> Probe<u64> {
        let timeout = Duration::from_secs(settings.timeout_seconds);
        if let Some(latency) = self.latency(&settings.check_url, timeout) {
            if let Some(volume) = &settings.volume_check {
                volumes.verify(self, volume, timeout)?;
            }
            return Ok(latency);
        }
        // Only diagnose a failed target. A healthy check needs no extra traffic.
        if settings.control_url != settings.check_url
            && self.latency(&settings.control_url, timeout).is_some()
        {
            return Err(FailureStage::Target);
        }
        if tcp_reachable(&self.node, timeout) == Some(false) {
            return Err(FailureStage::Address);
        }
        Err(FailureStage::Handshake)
    }

    pub fn latency(&self, url: &str, timeout: Duration) -> Option<u64> {
        let start = Instant::now();
        engine::probe(&self.client, url, timeout).ok()?;
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

// UDP transports do not establish TCP connections to the server.
fn tcp_reachable(node: &Node, timeout: Duration) -> Option<bool> {
    use std::net::{TcpStream, ToSocketAddrs};
    let out = node
        .outbound
        .as_array()
        .and_then(|h| h.last())
        .unwrap_or(&node.outbound);
    let key = match out["protocol"].as_str()? {
        "vless" | "vmess" => "vnext",
        "trojan" | "shadowsocks" | "socks" | "http" => "servers",
        _ => return None,
    };
    let endpoint = &out["settings"][key][0];
    let host = endpoint["address"].as_str()?;
    let port = u16::try_from(endpoint["port"].as_u64()?).ok()?;
    let start = Instant::now();
    Some((host, port).to_socket_addrs().is_ok_and(|mut addrs| {
        addrs.any(|addr| {
            TcpStream::connect_timeout(&addr, timeout.saturating_sub(start.elapsed())).is_ok()
        })
    }))
}

// Join in inventory order so equal timings keep the same deterministic priority.
pub(super) fn measure(
    batch: &[&Node],
    settings: &Settings,
    single: &Single,
    diagnose: Option<&VolumeSchedule>,
) -> Vec<Probe<Measurement<Session>>> {
    std::thread::scope(|scope| {
        let tasks: Vec<_> = batch
            .iter()
            .map(|node| {
                std::thread::Builder::new().spawn_scoped(scope, move || {
                    let engine = Session::start(single, node).ok_or(FailureStage::Handshake)?;
                    let latency = if let Some(volumes) = diagnose {
                        engine.check(settings, volumes)?
                    } else {
                        engine
                            .latency(
                                &settings.check_url,
                                Duration::from_secs(settings.timeout_seconds),
                            )
                            .ok_or(FailureStage::Target)?
                    };
                    Ok(Measurement { engine, latency })
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| {
                task.ok()
                    .and_then(|t| t.join().ok())
                    .unwrap_or(Err(FailureStage::Handshake))
            })
            .collect()
    })
}

#[derive(Default)]
pub(super) struct Pool {
    pub sessions: crate::relay::Sessions,
    pub single: Option<Single>,
}

impl Pool {
    pub fn allowed(&self, settings: &Settings, nodes: &[Node]) -> Vec<Node> {
        let live = self.sessions.counts();
        nodes
            .iter()
            .filter(|n| {
                settings.allows_node(&n.name)
                    || settings.services.iter().any(|service| {
                        !service.node_filter.empty()
                            && settings.allows_service_node(service, &n.name)
                    })
                    || live.contains_key(&n.name) && !settings.excluded_nodes.contains(&n.name)
            })
            .cloned()
            .collect()
    }

    pub fn update(
        &mut self,
        paths: &Paths,
        settings: &Settings,
        nodes: &[Node],
        changed: bool,
    ) -> bool {
        if !changed && self.single.as_mut().is_some_and(Single::alive) {
            return false;
        }
        let allowed = self.allowed(settings, nodes);
        let nodes = allowed.as_slice();
        let mut reset = false;
        if let Some(process) = &mut self.single {
            if process.alive() && (!changed || process.sync(settings, nodes).is_ok()) {
                return false;
            }
            self.single = None;
            reset = true;
        }
        if !nodes.is_empty() {
            match Single::tracked(paths, settings, nodes, self.sessions.clone()) {
                Ok(engine) => self.single = Some(engine),
                Err(_) => eprintln!("{}", crate::runtime_text::message!(routing_blocked)),
            }
        }
        reset
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_engine_retries_without_inventory_changes_and_keeps_legacy_pin() -> anyhow::Result<()>
    {
        let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") else {
            return Ok(());
        };
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().to_owned()))?;
        let mut settings: Settings = serde_json::from_value(json!({
            "engine_mode":"per-node",
            "fixed_node":"A",
            "xray_binary":temp.path().join("missing")
        }))?;
        let nodes = crate::subscription::parse(
            b"proxies: [{name: A, type: hysteria2, server: 127.0.0.1, port: 1, password: fixture}, {name: B, type: hysteria2, server: 127.0.0.1, port: 2, password: fixture}]",
        )?.nodes;
        let mut pool = Pool::default();
        pool.update(&paths, &settings, &nodes, true);
        assert!(pool.single.is_none());
        settings.xray_binary = binary;
        pool.update(&paths, &settings, &nodes, false);
        let engine = pool.single.as_ref().unwrap();
        assert!(engine.client(&nodes[0]).is_some());
        assert!(engine.client(&nodes[1]).is_none());
        assert_eq!(settings.fixed_node.as_deref(), Some("A"));
        Ok(())
    }

    #[test]
    fn address_diagnostics_use_only_the_first_tcp_hop() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let mut node = Node {
            name: "Test".into(),
            outbound: json!({"protocol":"hysteria","settings":{"address":"127.0.0.1","port":port}}),
        };
        let timeout = Duration::from_secs(1);
        assert_eq!(tcp_reachable(&node, timeout), None);
        node.outbound = json!({"protocol":"wireguard","settings":{"peers":[{"endpoint":format!("127.0.0.1:{port}")}]}});
        assert_eq!(tcp_reachable(&node, timeout), None);
        node.outbound = json!([node.outbound,{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":port}]}}]);
        assert_eq!(tcp_reachable(&node, timeout), Some(true));
        for protocol in ["http", "socks"] {
            node.outbound = json!({"protocol":protocol,"settings":{"servers":[{"address":"127.0.0.1","port":port}]}});
            assert_eq!(tcp_reachable(&node, timeout), Some(true));
        }
    }
}
