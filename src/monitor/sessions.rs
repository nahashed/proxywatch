use super::{FailureStage, Measurement, Node, Paths, Probe, Settings};
use crate::{
    engine::{self, Engine},
    relay::Route,
    single::Single,
};
use reqwest::blocking::Client;
use std::{
    collections::BTreeMap,
    io::Read,
    sync::Mutex,
    time::{Duration, Instant},
};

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
        let response = session
            .client
            .get(&check.url)
            .timeout(timeout)
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|_| FailureStage::Volume)?;
        if !response.status().is_success() {
            return Err(FailureStage::Volume);
        }
        let received = std::io::copy(&mut response.take(check.bytes), &mut std::io::sink())
            .map_err(|_| FailureStage::Volume)?;
        if received != check.bytes {
            return Err(FailureStage::Volume);
        }
        self.0.lock().unwrap().insert(
            name.clone(),
            Instant::now() + Duration::from_secs(check.interval_seconds),
        );
        Ok(())
    }
}

pub(super) struct Session {
    pub node: Node,
    pub route: Route,
    pub client: Client,
    // In per-node mode the session owns the process, including during connection drain.
    _process: Option<Engine>,
}

impl Session {
    fn start(settings: &Settings, single: Option<&Single>, node: &Node) -> Option<Self> {
        let (route, client, process) = if let Some(single) = single {
            (single.route(), single.client(node)?, None)
        } else {
            let child = Engine::start(settings, node).ok()?;
            (child.route, child.client.clone(), Some(child))
        };
        Some(Self {
            node: node.clone(),
            route,
            client,
            _process: process,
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
        "trojan" | "shadowsocks" => "servers",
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
    single: Option<&Single>,
    diagnose: Option<&VolumeSchedule>,
) -> Vec<Probe<Measurement<Session>>> {
    std::thread::scope(|scope| {
        let tasks: Vec<_> = batch
            .iter()
            .map(|node| {
                std::thread::Builder::new().spawn_scoped(scope, move || {
                    let engine =
                        Session::start(settings, single, node).ok_or(FailureStage::Handshake)?;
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
    // Keep independent nodes usable if one unsupported profile prevents a combined start.
    fallback: bool,
}

impl Pool {
    pub fn update(
        &mut self,
        paths: &Paths,
        settings: &Settings,
        nodes: &[Node],
        changed: bool,
    ) -> bool {
        use crate::{runtime_text::message, storage::EngineMode};
        if settings.engine_mode == EngineMode::PerNode {
            return false;
        }
        if !changed && self.fallback {
            return false;
        }
        if !changed && self.single.as_mut().is_some_and(Single::alive) {
            return false;
        }
        let live = self.sessions.counts();
        let allowed: Vec<_> = nodes
            .iter()
            .filter(|n| {
                settings.allows_node(&n.name)
                    || live.contains_key(&n.name) && !settings.excluded_nodes.contains(&n.name)
            })
            .cloned()
            .collect();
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
                Ok(engine) => {
                    reset |= self.fallback;
                    self.fallback = false;
                    self.single = Some(engine);
                }
                Err(_) if crate::routing::requires_single(settings) => {
                    eprintln!("{}", message!(routing_blocked));
                }
                Err(_) if !self.fallback => {
                    self.fallback = true;
                    eprintln!("{}", message!(single_fallback));
                }
                Err(_) => {}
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
    fn address_diagnostics_use_only_the_first_tcp_hop() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let mut node = Node {
            name: "Test".into(),
            outbound: json!({"protocol":"hysteria","settings":{"address":"127.0.0.1","port":port}}),
        };
        let timeout = Duration::from_secs(1);
        assert_eq!(tcp_reachable(&node, timeout), None);
        node.outbound = json!([node.outbound,{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":port}]}}]);
        assert_eq!(tcp_reachable(&node, timeout), Some(true));
    }
}
