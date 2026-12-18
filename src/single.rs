mod api;
pub(crate) mod balance;
mod dispatch;
pub(crate) mod fragment;
mod legacy;
mod lifetime;
mod plan;
pub(crate) use legacy::cleanup_legacy;
pub(crate) use lifetime::recover;

use crate::{
    engine::authenticated_proxy,
    relay::Route,
    runtime_text::message,
    storage::{Paths, ProxyAuth, Settings},
    subscription::Node,
};
use anyhow::{Context, Result, ensure};
use api::Api;
use dispatch::Dispatch;
use plan::{Plan, Registry, identity};
use reqwest::{blocking::Client, redirect::Policy};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::{SocketAddr, TcpStream},
    process::Child,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub fn tag(node: &Node) -> Option<String> {
    identity(node).ok().map(|(tag, _)| tag)
}

pub struct Single {
    child: Child,
    _owner: Option<tempfile::TempPath>,
    api: Api,
    registry: Registry,
    dispatch: Dispatch,
    balanced: Option<balance::Members>,
    route: Route,
    pub(crate) service_ports: BTreeMap<u16, SocketAddr>,
    selected: Mutex<BTreeMap<String, String>>,
    services: BTreeMap<usize, (bool, bool)>,
    bypass: Option<(SocketAddr, ProxyAuth)>,
    #[cfg(target_os = "linux")]
    pub(crate) gateway: Option<(SocketAddr, ProxyAuth)>,
    aliases: Mutex<BTreeMap<String, String>>,
    sessions: crate::relay::Sessions,
    binary: String,
}

fn startup_timeout(settings: &Settings) -> Duration {
    let timeout = Duration::from_secs(settings.timeout_seconds);
    // Selected interception loads domain lists for both routing and FakeDNS.
    // Slow gateways can need longer to bind the API than to probe a node.
    if settings
        .intercept
        .as_ref()
        .is_some_and(|gateway| gateway.scope == crate::intercept::Scope::Selected)
    {
        timeout.max(Duration::from_secs(35))
    } else {
        timeout
    }
}

impl Single {
    #[cfg(test)]
    pub fn start(paths: &Paths, settings: &Settings, nodes: &[Node]) -> Result<Self> {
        Self::tracked(paths, settings, nodes, crate::relay::Sessions::default())
    }

    pub fn tracked(
        paths: &Paths,
        settings: &Settings,
        nodes: &[Node],
        sessions: crate::relay::Sessions,
    ) -> Result<Self> {
        let mut api = Api::new(paths, &settings.xray_binary)?;
        api.geo_dir = crate::geo::directory(paths, settings)?;
        let mut plan = Plan::prepare(settings, nodes, &Registry::new())?;
        let (route, mut config) = plan.configure(settings, &api.socket)?;
        // A later reload can add the first service. Keep the private dispatcher
        // pipe ready for session attribution without writing access logs to disk.
        config["log"] = json!({"loglevel":"warning","access":""});
        plan.release();
        let child = api.launch(&config)?;
        let mut engine = Self {
            child,
            _owner: None,
            sessions,
            aliases: Mutex::default(),
            binary: settings.xray_binary.clone(),
            api,
            registry: plan.registry,
            service_ports: plan.service_ports,
            dispatch: plan.dispatch,
            balanced: None,
            bypass: plan.bypass,
            #[cfg(target_os = "linux")]
            gateway: plan.gateway,
            route,
            selected: Mutex::new(BTreeMap::new()),
            services: Self::permissions(settings),
        };
        // Drain the pipe before recording ownership can block on slow storage.
        if let Some(pipe) = engine.child.stdout.take() {
            let tracker = engine.sessions.clone();
            thread::Builder::new()
                .name("proxywatch-dispatch".into())
                .spawn(move || tracker.observe(pipe))?;
        }
        crate::subscription::device::require_core(settings, Some(engine.child.id()))?;
        engine._owner = Some(
            lifetime::record(paths, engine.api.directory.path(), engine.child.id())
                .context(message!(xray_control))?,
        );
        let start = Instant::now();
        let timeout = startup_timeout(settings);
        loop {
            ensure!(engine.alive(), message!(xray_exited));
            if engine.api.ready()?
                && [route.http, route.socks, route.mixed]
                    .into_iter()
                    .flatten()
                    .chain(engine.service_ports.values().copied())
                    .all(|address| {
                        TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok()
                    })
            {
                engine.select(None)?;
                return Ok(engine);
            }
            ensure!(start.elapsed() < timeout, message!(xray_timeout));
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn permissions(settings: &Settings) -> BTreeMap<usize, (bool, bool)> {
        settings
            .services
            .iter()
            .enumerate()
            .filter(|(_, service)| service.own_route)
            .map(|(index, service)| (index, (service.allow_direct, service.allow_direct_bypass)))
            .collect()
    }

    // A failed RPC may leave a partial batch on the server. The caller must
    // discard this process on error, never use its old registry to retry.
    pub fn sync(&mut self, settings: &Settings, nodes: &[Node]) -> Result<()> {
        crate::subscription::device::require_core(settings, Some(self.child.id()))?;
        let mut plan = Plan::prepare(settings, nodes, &self.registry)?;
        // Revoke the old selector before removing handlers, including an
        // alias kept temporarily for a draining connection.
        if self
            .balanced
            .as_ref()
            .is_some_and(|pool| !pool.covered_by(&plan.registry, settings))
        {
            self.select(None)?;
        }
        let obsolete: Vec<_> = self
            .registry
            .keys()
            .filter(|tag| !plan.registry.contains_key(*tag))
            .map(String::as_str)
            .collect();
        let aliases = self.aliases.lock().unwrap();
        let mut obsolete = obsolete;
        obsolete.extend(
            aliases
                .iter()
                .filter(|(_, tag)| !plan.registry.contains_key(*tag))
                .map(|(alias, _)| alias.as_str()),
        );
        let retired: Vec<_> = self
            .selected
            .get_mut()
            .unwrap()
            .iter()
            .filter(|(_, tag)| obsolete.contains(&tag.as_str()))
            .map(|(name, _)| name.clone())
            .collect();
        for name in retired {
            self.override_route(&name, "block".to_owned())?;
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
            let probes: Vec<_> = obsolete
                .iter()
                .filter(|tag| tag.starts_with("node-"))
                .map(|tag| format!("probe-{tag}"))
                .collect();
            let tags: Vec<_> = probes.iter().map(String::as_str).collect();
            self.api.call("rmi", &tags, None)?;
            self.api.call("rmrules", &tags, None)?;
            // Remove consumers before the dialers shared by their service aliases.
            let dialers = obsolete
                .iter()
                .filter_map(|tag| self.registry.get(*tag))
                .flat_map(|probe| probe.dialers.iter().map(String::as_str))
                .collect::<Vec<_>>();
            obsolete.extend(dialers);
            self.api.call("rmo", &obsolete, None)?;
        }
        for tag in obsolete {
            self.sessions.forget(tag);
        }
        drop(aliases);
        self.aliases
            .get_mut()
            .unwrap()
            .retain(|_, tag| plan.registry.contains_key(tag));
        self.registry = plan.registry;
        Ok(())
    }

    // Install new handlers under private tags first. A single adrules call
    // replaces the rules and balancers, so every new selector initially blocks.
    // Old handlers remain valid throughout rollback and for established streams.
    pub fn reconfigure(
        &mut self,
        settings: &Settings,
        nodes: &[Node],
        active: Option<&Node>,
    ) -> Result<()> {
        crate::subscription::device::require_core(settings, Some(self.child.id()))?;
        let mut plan = Plan::prepare(settings, nodes, &self.registry)?;
        let dispatch = Dispatch::prepare(settings, &self.dispatch)?;
        let routing = dispatch.routing(&plan.registry);
        let target = active
            .map(|node| Self::registered_in(&plan.registry, node))
            .transpose()?;
        plan.outbounds
            .extend(dispatch.added(&self.dispatch).cloned());
        // Let Xray compile the complete rule set (including Go regular
        // expressions and local geo data) before touching the live router.
        self.api.check(
            &json!({"routing":routing,"inbounds":plan.inbounds,"outbounds":plan.outbounds}),
        )?;
        let mut replacing = false;
        let applied = (|| -> Result<()> {
            if !plan.outbounds.is_empty() {
                self.api
                    .call("ado", &[], Some(&json!({"outbounds":plan.outbounds})))?;
            }
            if !plan.inbounds.is_empty() {
                plan.release();
                self.api
                    .call("adi", &[], Some(&json!({"inbounds":plan.inbounds})))?;
            }
            replacing = true;
            self.replace_rules(&routing)?;
            if let Some(tag) = &target {
                self.api.call("bo", &["-b", "main", tag], None)?;
            }
            Ok(())
        })();
        if let Err(error) = applied {
            // Do not continue to forward if the control plane itself failed
            // during rollback. The monitor will restore the previous settings.
            if replacing && self.restore_rules().is_err() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            } else {
                self.remove_handlers(
                    "rmi",
                    plan.inbounds.iter().map(|v| v["tag"].as_str().unwrap()),
                );
                self.remove_handlers(
                    "rmo",
                    plan.outbounds
                        .iter()
                        .rev()
                        .map(|v| v["tag"].as_str().unwrap()),
                );
            }
            return Err(error);
        }
        self.balanced = None;
        let selected = self.selected.get_mut().unwrap();
        selected.clear();
        if let (Some(tag), Some(node)) = (target, active) {
            self.sessions.target(&tag, None, &node.name);
            selected.insert("main".into(), tag);
        }
        self.services = Self::permissions(settings);

        // No rule points at retired entries after the commit. A failed
        // cleanup must never be reported as a rejected settings update.
        let old = std::mem::replace(&mut self.registry, plan.registry);
        let previous = std::mem::replace(&mut self.dispatch, dispatch);
        let retired = old
            .keys()
            .filter(|tag| !self.registry.contains_key(*tag))
            .collect::<Vec<_>>();
        let probes: Vec<_> = retired.iter().map(|tag| format!("probe-{tag}")).collect();
        self.remove_handlers("rmi", probes.iter().map(String::as_str));
        let mut obsolete = Vec::new();
        self.aliases.get_mut().unwrap().retain(|alias, tag| {
            if self.registry.contains_key(tag) {
                return true;
            }
            obsolete.push(alias.clone());
            false
        });
        for tag in retired {
            obsolete.push(tag.clone());
            obsolete.extend(old[tag].dialers.iter().cloned());
        }
        for tag in &obsolete {
            self.sessions.forget(tag);
        }
        self.remove_handlers(
            "rmo",
            obsolete.iter().map(String::as_str).chain(
                previous
                    .added(&self.dispatch)
                    .map(|v| v["tag"].as_str().unwrap()),
            ),
        );
        Ok(())
    }

    fn remove_handlers<'a>(&self, command: &str, tags: impl Iterator<Item = &'a str>) {
        let tags = tags.collect::<Vec<_>>();
        if !tags.is_empty() {
            let _ = self.api.call(command, &tags, None);
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn registered(&self, node: &Node) -> Result<String> {
        Self::registered_in(&self.registry, node)
    }

    fn registered_in(registry: &Registry, node: &Node) -> Result<String> {
        let (tag, hash) = identity(node)?;
        // Public tags identify profiles. Only the private registration differs
        // between two aliases with different node_bypass settings.
        [plan::fragment_tag(&tag), tag]
            .into_iter()
            .find(|candidate| {
                registry.get(candidate).is_some_and(|probe| {
                    probe.fingerprint.as_ref() == hash.as_ref() && probe.names.contains(&node.name)
                })
            })
            .context(message!(xray_missing_node))
    }

    pub fn select(&self, node: Option<&Node>) -> Result<()> {
        let tag = match node {
            Some(node) => {
                let tag = self.registered(node)?;
                self.sessions.target(&tag, None, &node.name);
                tag
            }
            None => "block".to_owned(),
        };
        self.select_main(tag)
    }

    pub fn select_service(
        &self,
        index: usize,
        node: Option<&Node>,
        direct: bool,
        bypass: bool,
    ) -> Result<()> {
        let (allow_direct, allow_bypass) = *self
            .services
            .get(&index)
            .context(message!(invalid_service_domains))?;
        let tag = match (node, direct, bypass) {
            (Some(node), false, false) => {
                // Distinct dispatcher tags identify a service even when its node
                // and the main route are identical. Install only on first use.
                let base = self.registered(node)?;
                let tag = format!("svc-{index}-{base}");
                let mut aliases = self.aliases.lock().unwrap();
                if !aliases.contains_key(&tag) {
                    let hops = node.validated_hops()?;
                    let outbound = plan::tagged_outbound(
                        &hops[0],
                        &tag,
                        self.registry[&base].dialers.first(),
                        &self.binary,
                    );
                    self.api
                        .call("ado", &[], Some(&json!({"outbounds":[outbound]})))?;
                    aliases.insert(tag.clone(), base);
                }
                self.sessions.target(&tag, Some(index), &node.name);
                tag
            }
            (None, false, true) if allow_bypass => self.dispatch.tag("direct-dpi"),
            (None, true, false) if allow_direct => self.dispatch.tag("direct"),
            (None, false, false) => "block".to_owned(),
            _ => anyhow::bail!(message!(invalid_service_domains)),
        };
        self.override_route(&crate::routing::service_tag(index), tag)
    }

    fn override_route(&self, name: &str, tag: String) -> Result<()> {
        let mut selected = self.selected.lock().unwrap();
        if selected.get(name) != Some(&tag) {
            self.api.call("bo", &["-b", name, &tag], None)?;
            selected.insert(name.to_owned(), tag);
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
        let aliases = self.aliases.lock().unwrap();
        for counter in counters.stat {
            let Some((tag, direction)) = counter
                .name
                .strip_prefix("outbound>>>")
                .and_then(|name| name.split_once(">>>traffic>>>"))
            else {
                continue;
            };
            let Some(probe) = self
                .registry
                .get(aliases.get(tag).map_or(tag, String::as_str))
            else {
                continue;
            };
            for name in &probe.names {
                let usage = totals.entry(name.clone()).or_default();
                match direction {
                    "uplink" => usage.0 = usage.0.saturating_add(counter.value),
                    "downlink" => usage.1 = usage.1.saturating_add(counter.value),
                    _ => {}
                }
            }
        }
        Ok(totals)
    }

    pub fn probe_endpoint(&self, node: &Node) -> Option<(SocketAddr, ProxyAuth)> {
        let probe = self.registry.get(&self.registered(node).ok()?)?;
        Some((probe.address, probe.auth.clone()))
    }

    pub fn client(&self, node: &Node) -> Option<Client> {
        Self::build_client(self.probe_endpoint(node)?)
    }

    pub fn bypass_client(&self) -> Option<Client> {
        Self::build_client(self.bypass.clone()?)
    }

    fn build_client((address, auth): (SocketAddr, ProxyAuth)) -> Option<Client> {
        let proxy = authenticated_proxy(&format!("http://{address}"), Some(&auth)).ok()?;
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
