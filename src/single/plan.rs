use crate::{
    config::inbound,
    profile::{adapt_udp_hop, validate_outbound},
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
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr, TcpListener},
};

#[derive(Clone)]
pub(super) struct Probe {
    pub fingerprint: Digest,
    pub address: SocketAddr,
    pub auth: ProxyAuth,
    pub names: Vec<String>,
}

pub(super) type Registry = BTreeMap<String, Probe>;

pub(super) fn identity(node: &Node) -> Result<(String, Digest)> {
    let mut canonical = node.outbound.clone();
    canonical.sort_all_objects();
    let hash = digest(&SHA256, &serde_json::to_vec(&canonical)?);
    let short = u32::from_be_bytes(hash.as_ref()[..4].try_into().unwrap());
    Ok((format!("node-{short:08x}"), hash))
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
    pub inbounds: Vec<Value>,
    pub outbounds: Vec<Value>,
    pub rules: Vec<Value>,
    reservations: Vec<TcpListener>,
}

impl Plan {
    fn reserve(&mut self) -> Result<SocketAddr> {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context(message!(prepare_xray))?;
        let address = socket.local_addr()?;
        self.reservations.push(socket);
        Ok(address)
    }

    pub fn release(&mut self) {
        self.reservations.clear();
    }

    pub fn prepare(settings: &Settings, nodes: &[Node], existing: &Registry) -> Result<Self> {
        let mut plan = Self::default();
        for node in nodes {
            let (tag, fingerprint) = identity(node)?;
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
            validate_outbound(&node.outbound)?;
            let mut config = json!({"outbounds":[node.outbound]});
            adapt_udp_hop(&mut config, &settings.xray_binary);
            let mut outbound = config["outbounds"][0].take();
            outbound["tag"] = json!(tag);
            let address = plan.reserve()?;
            let auth = credentials()?;
            let mut probe = inbound("http", address.port(), Some(&auth), false);
            probe["tag"] = json!(format!("probe-{tag}"));
            plan.rules.push(json!({"type":"field","ruleTag":probe["tag"],"inboundTag":[probe["tag"]],"outboundTag":tag}));
            plan.inbounds.push(probe);
            plan.outbounds.push(outbound);
            plan.registry.insert(
                tag,
                Probe {
                    fingerprint,
                    auth,
                    address,
                    names: vec![node.name.clone()],
                },
            );
        }
        Ok(plan)
    }

    pub fn configure(&mut self, settings: &Settings, socket: &str) -> Result<(Route, Value)> {
        let mut tags = Vec::new();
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
            tags.push(protocol.to_owned());
            Ok(Some(address))
        };
        let route = Route {
            http: endpoint("http", settings.http_port)?,
            socks: endpoint("socks", settings.socks_port)?,
            mixed: endpoint("mixed", settings.mixed_port)?,
        };
        ensure!(!tags.is_empty(), message!(no_listeners));
        self.rules
            .push(json!({"type":"field","ruleTag":"main","inboundTag":tags,"balancerTag":"main"}));
        self.outbounds
            .insert(0, json!({"tag":"block","protocol":"blackhole"}));
        // Override may select any registered outbound. Restrict the automatic
        // selector to blackhole so even a missing override fails closed.
        let config = json!({
            "log":{"loglevel":"none"},
            "api":{"tag":"api","listen":format!("{socket},0600"),"services":["RoutingService","HandlerService","StatsService"]},
            "stats":{}, "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
            "inbounds":self.inbounds, "outbounds":self.outbounds,
            "routing":{"balancers":[{"tag":"main","selector":["block"],"strategy":{"type":"random"}}],"rules":self.rules}
        });
        Ok((route, config))
    }
}
