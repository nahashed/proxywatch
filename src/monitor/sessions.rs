use super::{Measurement, Node, Paths, Settings};
use crate::{
    engine::{self, Engine},
    relay::Route,
    single::Single,
};
use reqwest::blocking::Client;
use std::time::{Duration, Instant};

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

    pub fn latency(&self, url: &str, timeout: Duration) -> Option<u64> {
        let start = Instant::now();
        engine::probe(&self.client, url, timeout).ok()?;
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
}

// Join in inventory order so equal timings keep the same deterministic priority.
pub(super) fn measure(
    batch: &[&Node],
    settings: &Settings,
    single: Option<&Single>,
) -> Vec<Option<Measurement<Session>>> {
    std::thread::scope(|scope| {
        let tasks: Vec<_> = batch
            .iter()
            .map(|node| {
                std::thread::Builder::new().spawn_scoped(scope, move || {
                    let engine = Session::start(settings, single, node)?;
                    let latency = engine.latency(
                        &settings.check_url,
                        Duration::from_secs(settings.timeout_seconds),
                    )?;
                    Some(Measurement { engine, latency })
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| task.ok()?.join().ok()?)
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
