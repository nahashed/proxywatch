mod api;
mod plan;

use crate::{
    engine::authenticated_proxy,
    relay::Route,
    runtime_text::message,
    storage::{Paths, Settings},
    subscription::Node,
};
use anyhow::{Context, Result, ensure};
use api::Api;
use plan::{Plan, Registry, identity};
use reqwest::{blocking::Client, redirect::Policy};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::TcpStream,
    process::Child,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub struct Single {
    child: Child,
    api: Api,
    registry: Registry,
    route: Route,
    selected: Mutex<String>,
}

impl Single {
    pub fn start(paths: &Paths, settings: &Settings, nodes: &[Node]) -> Result<Self> {
        let api = Api::new(paths, &settings.xray_binary)?;
        let mut plan = Plan::prepare(settings, nodes, &Registry::new())?;
        let (route, config) = plan.configure(settings, &api.socket)?;
        plan.release();
        let child = api.launch(&config)?;
        let mut engine = Self {
            child,
            api,
            registry: plan.registry,
            route,
            selected: Mutex::new(String::new()),
        };
        let start = Instant::now();
        loop {
            ensure!(engine.alive(), message!(xray_exited));
            if engine.api.ready()?
                && [route.http, route.socks, route.mixed]
                    .into_iter()
                    .flatten()
                    .all(|address| {
                        TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok()
                    })
            {
                engine.select(None)?;
                return Ok(engine);
            }
            ensure!(
                start.elapsed() < Duration::from_secs(settings.timeout_seconds),
                message!(xray_timeout)
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    // A failed RPC may leave a partial batch on the server. The caller must
    // discard this process on error, never use its old registry to retry.
    pub fn sync(&mut self, settings: &Settings, nodes: &[Node]) -> Result<()> {
        let mut plan = Plan::prepare(settings, nodes, &self.registry)?;
        let obsolete: Vec<_> = self
            .registry
            .keys()
            .filter(|tag| !plan.registry.contains_key(*tag))
            .map(String::as_str)
            .collect();
        if obsolete.contains(&self.selected.get_mut().unwrap().as_str()) {
            self.select(None)?;
        }
        if !plan.outbounds.is_empty() {
            self.api
                .call("ado", &[], Some(&json!({"outbounds":plan.outbounds})))?;
            self.api.call(
                "adrules",
                &["-append"],
                Some(&json!({"routing":{"rules":plan.rules}})),
            )?;
            plan.release();
            self.api
                .call("adi", &[], Some(&json!({"inbounds":plan.inbounds})))?;
        }
        if !obsolete.is_empty() {
            let probes: Vec<_> = obsolete.iter().map(|tag| format!("probe-{tag}")).collect();
            let tags: Vec<_> = probes.iter().map(String::as_str).collect();
            self.api.call("rmi", &tags, None)?;
            self.api.call("rmrules", &tags, None)?;
            self.api.call("rmo", &obsolete, None)?;
        }
        self.registry = plan.registry;
        Ok(())
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn registered(&self, node: &Node) -> Result<String> {
        let (tag, hash) = identity(node)?;
        ensure!(
            self.registry
                .get(&tag)
                .is_some_and(|probe| probe.fingerprint.as_ref() == hash.as_ref()),
            message!(xray_missing_node)
        );
        Ok(tag)
    }

    pub fn select(&self, node: Option<&Node>) -> Result<()> {
        let tag = match node {
            Some(node) => self.registered(node)?,
            None => "block".to_owned(),
        };
        let mut selected = self.selected.lock().unwrap();
        if *selected != tag {
            self.api.call("bo", &["-b", "main", &tag], None)?;
            *selected = tag;
        }
        Ok(())
    }

    pub fn stats(&self) -> Result<BTreeMap<String, (u64, u64)>> {
        #[derive(Deserialize)]
        struct Counters {
            #[serde(default)]
            stat: Vec<Counter>,
        }
        #[derive(Deserialize)]
        struct Counter {
            name: String,
            #[serde(default)]
            value: u64,
        }
        let output = self
            .api
            .call("statsquery", &["-pattern", "outbound>>>"], None)?;
        let counters: Counters = serde_json::from_slice(&output).context(message!(xray_control))?;
        let mut totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for counter in counters.stat {
            let Some((tag, direction)) = counter
                .name
                .strip_prefix("outbound>>>")
                .and_then(|name| name.split_once(">>>traffic>>>"))
            else {
                continue;
            };
            let Some(probe) = self.registry.get(tag) else {
                continue;
            };
            for name in &probe.names {
                let usage = totals.entry(name.clone()).or_default();
                match direction {
                    "uplink" => usage.0 = counter.value,
                    "downlink" => usage.1 = counter.value,
                    _ => {}
                }
            }
        }
        Ok(totals)
    }

    pub fn client(&self, node: &Node) -> Option<Client> {
        let probe = self.registry.get(&self.registered(node).ok()?)?;
        let proxy =
            authenticated_proxy(&format!("http://{}", probe.address), Some(&probe.auth)).ok()?;
        // Each blocking Client owns a runtime thread. Build only for the nodes
        // currently being checked instead of one per subscription entry.
        Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(Policy::none())
            .user_agent(concat!("Proxywatch/", env!("CARGO_PKG_VERSION")))
            .build()
            .ok()
    }

    pub fn route(&self) -> Route {
        self.route
    }
}

impl Drop for Single {
    fn drop(&mut self) {
        if self.child.kill().is_err() && !matches!(self.child.try_wait(), Ok(Some(_))) {
            eprintln!("{}", message!(stop_xray));
        }
        if self.child.wait().is_err() {
            eprintln!("{}", message!(wait_xray));
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/single.rs"]
mod tests;
