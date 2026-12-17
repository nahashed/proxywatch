use crate::{
    storage::{Settings, State},
    subscription::Node,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

fn timestamp(seconds: u64) -> String {
    let t = i64::try_from(seconds)
        .ok()
        .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn protocol(node: &Node) -> &'static str {
    match node.outbound["protocol"].as_str() {
        Some("vless") => "VLESS",
        Some("vmess") => "Vmess",
        Some("trojan") => "Trojan",
        Some("shadowsocks") => "Shadowsocks",
        Some("hysteria" | "hysteria2") => "Hysteria2",
        Some("socks") => "Socks5",
        Some("http") => "Http",
        Some("wireguard") => "WireGuard",
        Some("freedom") if crate::subscription::device::is_bound(&node.outbound) => "Interface",
        _ => "Xray",
    }
}

#[derive(Default)]
pub(super) struct View {
    pub configs: Value,
    pub proxies: Map<String, Value>,
    pub groups: Vec<String>,
    pub providers: Value,
    pub rules: Vec<Value>,
    pub routes: BTreeMap<String, String>,
    pub pins: BTreeMap<String, String>,
    // Subscription labels may contain credentials. Keep both lookup directions private.
    pub aliases: BTreeMap<String, String>,
    pub names: BTreeMap<String, String>,
    next_node: usize,
    counters: BTreeMap<String, [u64; 2]>,
    pub totals: [u64; 2],
    pub check_url: String,
    pub status: &'static str,
}

impl View {
    pub fn update(&mut self, settings: &Settings, state: &State, nodes: &[Node]) {
        self.configs = json!({
            "port":settings.http_port.unwrap_or_default(),
            "socks-port":settings.socks_port.unwrap_or_default(),
            "mixed-port":settings.mixed_port.unwrap_or_default(),
            "allow-lan":!settings.listen_address.is_loopback(),
            "mode":"rule","mode-list":["rule"],"log-level":"info",
            "tun":{"enable":settings.tun.is_some()}
        });
        self.check_url.clone_from(&settings.check_url);
        self.status = if state.paused {
            "paused"
        } else if state.outage {
            "outage"
        } else if state.active.is_some() {
            "active"
        } else {
            "waiting"
        };
        // Pinning a route removes other health records. Remember their last counters
        // while the nodes still exist, so returning to a node never replays old traffic.
        self.counters
            .retain(|name, _| state.nodes.contains_key(name) || self.aliases.contains_key(name));
        for (name, health) in &state.nodes {
            let (Some(up), Some(down)) = (health.upload_bytes, health.download_bytes) else {
                continue;
            };
            let last = self.counters.entry(name.clone()).or_default();
            for (i, bytes) in [up, down].into_iter().enumerate() {
                let delta = bytes.checked_sub(last[i]).unwrap_or(bytes);
                self.totals[i] = self.totals[i].saturating_add(delta);
                last[i] = bytes;
            }
        }

        self.proxies.clear();
        self.routes.clear();
        self.pins.clear();
        self.names.clear();
        self.rules.clear();
        self.groups.clear();
        let mut old = std::mem::take(&mut self.aliases);
        let mut members = Vec::new();
        let mut entries = Vec::new();
        for node in nodes {
            if settings.excluded_nodes.contains(&node.name)
                || node.name == "auto"
                || !(settings.node_filter.allows(&node.name)
                    || settings
                        .services
                        .iter()
                        .any(|s| s.own_route && settings.allows_service_node(s, &node.name)))
            {
                continue;
            }
            // Never recycle a disappeared node's alias for a different node during this run.
            let alias = old.remove(&node.name).unwrap_or_else(|| {
                self.next_node += 1;
                format!("Node {}", self.next_node)
            });
            let health = state.nodes.get(&node.name);
            let alive = health.and_then(|h| h.available).unwrap_or(false);
            let history = match health.filter(|h| h.checked_at != 0) {
                Some(h) => {
                    json!([{"time":timestamp(h.checked_at),"delay":if alive {h.latency_ms.unwrap_or_default().max(1)} else {0}}])
                }
                None => json!([]),
            };
            let kind = protocol(node);
            let entry = json!({"name":alias, "type":kind, "alive":alive,
                "udp":settings.udp && kind != "Http","history":history,"extra":{},"provider-name":"Proxywatch"});
            self.proxies.insert(alias.clone(), entry.clone());
            self.names.insert(alias.clone(), node.name.clone());
            self.aliases.insert(node.name.clone(), alias.clone());
            members.push(alias);
            entries.push(entry);
        }
        let mut provider = json!({"name":"Proxywatch","type":"Proxy",
            "vehicleType":if settings.subscription_url.is_empty() {"File"} else {"HTTP"},
            "proxies":entries});
        if let Some(meta) = &state.subscription {
            provider["subscriptionInfo"] = json!({
                "Upload":0,"Download":meta.used_bytes.unwrap_or_default(),
                "Total":meta.total_bytes.unwrap_or_default(),"Expire":meta.expire_at.unwrap_or_default()
            });
        }
        self.providers = json!({"providers":{"Proxywatch":provider}});
        let selected = |name: &Option<String>| {
            name.as_ref()
                .and_then(|n| self.aliases.get(n))
                .cloned()
                .unwrap_or_default()
        };
        let main = selected(&state.active);
        let selector = |name: &str, now: &str, all: &[String]| {
            json!({
                "name":name,"type":"Selector","now":now,"all":all,"history":[],"extra":{},
                "alive":!now.is_empty(),"udp":settings.udp,"hidden":false,"testUrl":"","icon":""
            })
        };
        self.groups.push("Main".into());
        self.pins
            .insert("Main".into(), selected(&settings.fixed_node));
        self.routes.insert("Main".into(), "/v1/route".into());
        let candidates: Vec<_> = members
            .iter()
            .filter(|alias| {
                let name = &self.names[*alias];
                settings.can_pin_main(name)
                    && settings
                        .services
                        .iter()
                        .filter_map(|s| s.fixed_node.as_ref())
                        .all(|pin| pin == name)
            })
            .cloned()
            .collect();
        // Keep a selector so a manual pin can suspend automatic balancing.
        let mut group = selector("Main", &main, &candidates);
        if state.main_direct {
            self.proxies.insert(
                "DIRECT".into(),
                json!({"name":"DIRECT","type":"Direct","alive":true,"history":[],"extra":{}}),
            );
            group["now"] = json!("DIRECT");
        }
        group["balance"] = if state.main_direct || state.paused || settings.fixed_node.is_some() {
            json!({"mode":"off"})
        } else {
            json!(settings.balance)
        };
        self.proxies.insert("Main".into(), group);
        for (i, service) in settings.services.iter().enumerate() {
            let group = format!("Service {}", i + 1);
            let mut entry = if service.own_route {
                self.routes.insert(
                    group.clone(),
                    format!("/v1/services/{}/route", service.name),
                );
                self.pins
                    .insert(group.clone(), selected(&service.fixed_node));
                let current = state.services.get(&service.name);
                let now = current.map(|s| selected(&s.active)).unwrap_or_default();
                let candidates: Vec<_> = members
                    .iter()
                    .filter(|alias| settings.allows_service_node(service, &self.names[*alias]))
                    .cloned()
                    .collect();
                let mut entry = selector(&group, &now, &candidates);
                if current.is_some_and(|s| s.direct || s.direct_bypass) {
                    self.proxies.entry("DIRECT").or_insert_with(||json!({"name":"DIRECT","type":"Direct","alive":true,"history":[],"extra":{}}));
                    entry["now"] = json!("DIRECT");
                }
                let network = |rule: &String| {
                    rule.starts_with("geoip:") || crate::routing::valid_network(rule)
                };
                if service.domains.iter().any(|rule| !network(rule)) {
                    self.rules.push(json!({"type":"DomainSuffix","payload":"[redacted]","proxy":group,"size":-1}));
                }
                if service.domains.iter().any(network) {
                    self.rules.push(
                        json!({"type":"IPCIDR","payload":"[redacted]","proxy":group,"size":-1}),
                    );
                }
                for (_, port) in service.listeners() {
                    self.rules.push(
                        json!({"type":"InPort","payload":port.to_string(),"proxy":group,"size":-1}),
                    );
                }
                entry
            } else {
                let mut entry = selector(&group, "Main", &["Main".into()]);
                entry["type"] = json!("Fallback");
                entry
            };
            entry["alive"] = json!(
                state
                    .services
                    .get(&service.name)
                    .is_some_and(|s| s.available)
            );
            self.groups.push(group.clone());
            self.proxies.insert(group, entry);
        }
        self.rules
            .push(json!({"type":"Match","payload":"","proxy":"Main","size":-1}));
        let mut global = selector("GLOBAL", "Main", &self.groups);
        global["hidden"] = json!(true);
        self.proxies.insert("GLOBAL".into(), global);
    }
}
