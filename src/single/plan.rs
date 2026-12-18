use super::dispatch::{Dispatch, probe_rule};
use crate::{
    config::inbound,
    profile::adapt_udp_hop,
    relay::Route,
    runtime_text::message,
    storage::{ProxyAuth, Settings},
    subscription::Node,
};
use anyhow::{Context, Result, ensure};
use ring::{
    digest::{Digest, SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Clone)]
pub(super) struct Probe {
    pub fingerprint: Digest,
    pub address: SocketAddr,
    pub auth: ProxyAuth,
    pub names: Vec<String>,
    pub dialers: Vec<String>,
}

pub(super) type Registry = BTreeMap<String, Probe>;

pub(super) fn identity(node: &Node) -> Result<(String, Digest)> {
    let mut canonical = node.outbound.clone();
    canonical.sort_all_objects();
    let hash = digest(&SHA256, &serde_json::to_vec(&canonical)?);
    let short = u32::from_be_bytes(hash.as_ref()[..4].try_into().unwrap());
    Ok((format!("node-{short:08x}"), hash))
}

// Xray balancer selectors match prefixes. A plain tag must never select
// another registration of the same profile with fragmentation enabled.
pub(super) fn fragment_tag(tag: &str) -> String {
    format!("node-fragment-{tag}")
}

pub(super) fn tagged_outbound(
    hop: &Value,
    tag: &str,
    dialer: Option<&String>,
    binary: &str,
) -> Value {
    let mut config = json!({"outbounds":[hop]});
    adapt_udp_hop(&mut config, binary);
    let mut outbound = config["outbounds"][0].take();
    outbound["tag"] = json!(tag);
    if let Some(dialer) = dialer {
        outbound["streamSettings"]["sockopt"] = json!({"dialerProxy":dialer});
    }
    outbound
}

fn credentials() -> Result<ProxyAuth> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!(message!(prepare_xray)))?;
    let hex = |chunk: &[u8]| format!("{:032x}", u128::from_be_bytes(chunk.try_into().unwrap()));
    Ok(ProxyAuth {
        username: hex(&bytes[..16]),
        password: hex(&bytes[16..]),
    })
}

#[derive(Default)]
pub(super) struct Plan {
    pub registry: Registry,
    pub service_ports: BTreeMap<u16, SocketAddr>,
    pub dispatch: Dispatch,
    pub bypass: Option<(SocketAddr, ProxyAuth)>,
    pub gateway: Option<(SocketAddr, ProxyAuth)>,
    pub inbounds: Vec<Value>,
    pub outbounds: Vec<Value>,
    pub rules: Vec<Value>,
    reservations: Vec<socket2::Socket>,
}

impl Plan {
    fn reserve(&mut self) -> Result<SocketAddr> {
        let (socket, address) = crate::engine::reserve_port().context(message!(prepare_xray))?;
        self.reservations.push(socket);
        Ok(address)
    }

    pub fn release(&mut self) {
        self.reservations.clear();
    }

    pub fn prepare(settings: &Settings, nodes: &[Node], existing: &Registry) -> Result<Self> {
        let mut plan = Self::default();
        for node in nodes {
            crate::subscription::device::authorize(settings, node)?;
            let (mut tag, fingerprint) = identity(node)?;
            let fragment = settings.node_bypass.contains_key(&node.name);
            if fragment {
                tag = fragment_tag(&tag);
            }
            if let Some(probe) = plan.registry.get_mut(&tag) {
                ensure!(
                    probe.fingerprint.as_ref() == fingerprint.as_ref(),
                    message!(xray_tag_collision)
                );
                probe.names.push(node.name.clone());
                continue;
            }
            if let Some(known) = existing.get(&tag) {
                ensure!(
                    known.fingerprint.as_ref() == fingerprint.as_ref(),
                    message!(xray_tag_collision)
                );
                plan.registry.insert(
                    tag,
                    Probe {
                        names: vec![node.name.clone()],
                        ..known.clone()
                    },
                );
                continue;
            }
            let hops = node.validated_hops()?;
            let mut dialers = (1..hops.len())
                .map(|index| format!("hop-{index}-{tag}"))
                .collect::<Vec<_>>();
            if fragment {
                let name = format!("dial-{tag}");
                plan.outbounds.push(super::fragment::dialer(node, &name)?);
                dialers.push(name);
            }
            // Install dependencies before their consumers, including on hot updates.
            for (index, hop) in hops.iter().enumerate().rev() {
                let name = if index == 0 {
                    &tag
                } else {
                    &dialers[index - 1]
                };
                plan.outbounds.push(tagged_outbound(
                    hop,
                    name,
                    dialers.get(index),
                    &settings.xray_binary,
                ));
            }
            let address = plan.reserve()?;
            let auth = credentials()?;
            let mut probe = inbound("http", address.port(), Some(&auth), false);
            probe["tag"] = json!(format!("probe-{tag}"));
            plan.rules.push(probe_rule(&tag));
            plan.inbounds.push(probe);
            plan.registry.insert(
                tag,
                Probe {
                    fingerprint,
                    dialers,
                    auth,
                    address,
                    names: vec![node.name.clone()],
                },
            );
        }
        Ok(plan)
    }

    pub fn configure(&mut self, settings: &Settings, socket: &str) -> Result<(Route, Value)> {
        if settings.direct_bypass.is_some() {
            let address = self.reserve()?;
            let auth = credentials()?;
            let mut probe = inbound("http", address.port(), Some(&auth), false);
            probe["tag"] = json!("probe-direct-dpi");
            self.inbounds.push(probe);
            self.bypass = Some((address, auth));
        }
        if settings.intercept.is_some() {
            let address = self.reserve()?;
            let auth = credentials()?;
            let mut probe = inbound("http", address.port(), Some(&auth), false);
            probe["tag"] = json!(crate::intercept::xray::CONTROL);
            self.inbounds.push(probe);
            self.gateway = Some((address, auth));
        }
        let mut endpoint = |protocol: &str, port: Option<u16>| -> Result<Option<SocketAddr>> {
            if port.is_none() {
                return Ok(None);
            }
            let address = self.reserve()?;
            self.inbounds.push(inbound(
                protocol,
                address.port(),
                settings.proxy_auth.as_ref(),
                settings.udp,
            ));
            Ok(Some(address))
        };
        let route = Route {
            http: endpoint("http", settings.http_port)?,
            socks: endpoint("socks", settings.socks_port)?,
            mixed: endpoint("mixed", settings.mixed_port)?,
        };
        ensure!(
            route.http.is_some() || route.socks.is_some() || route.mixed.is_some(),
            message!(no_listeners)
        );
        for (protocol, port) in settings.service_listeners() {
            let address = self.reserve()?;
            let mut listener = inbound(
                protocol,
                address.port(),
                settings.proxy_auth.as_ref(),
                settings.udp,
            );
            listener["tag"] = json!(crate::routing::inbound_tag(port));
            self.inbounds.push(listener);
            self.service_ports.insert(port, address);
        }
        if let Some(tun) = &settings.tun {
            // Repeat preflight for each new Xray process. Route changes can
            // invalidate the interface discovered when the monitor started.
            self.inbounds.push(tun.inbound()?);
        }
        let empty = Dispatch::default();
        self.dispatch = Dispatch::prepare(settings, &empty)?;
        self.outbounds.extend(self.dispatch.added(&empty).cloned());
        self.outbounds
            .insert(0, json!({"tag":"block","protocol":"blackhole"}));
        // Override may select any registered outbound. Restrict the automatic
        // selector to blackhole so even a missing override fails closed.
        let mut config = json!({
            "log":{"loglevel":"none"},
            "api":{"tag":"api","listen":format!("{socket},0600"),"services":["RoutingService","HandlerService","StatsService"]},
            "stats":{}, "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
            "inbounds":self.inbounds, "outbounds":self.outbounds,
            "routing":self.dispatch.routing(&self.registry)
        });
        if let Some(intercept) = &settings.intercept {
            crate::intercept::xray::configure(settings, intercept, &mut config);
        }
        Ok((route, config))
    }
}
