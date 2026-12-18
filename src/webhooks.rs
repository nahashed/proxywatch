mod delivery;
pub use delivery::Queue;

use crate::{
    runtime_text::message,
    storage::{Event, Settings},
};
use anyhow::{Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

const EVENTS: &[&str] = &[
    "route.switched",
    "route.failback",
    "route.outage",
    "route.recovered",
    "route.direct",
    "route.proxy",
    "route.blocked",
    "internet.down",
    "internet.up",
    "intercept.active",
    "intercept.repaired",
    "intercept.xray",
    "intercept.memory",
    "intercept.firewall",
    "intercept.tproxy_unavailable",
    "intercept.dns",
    "intercept.request",
    "node.up",
    "node.down",
    "service.route.switched",
    "service.outage",
    "endpoint.changed",
    "subscription.updated",
    "subscription.expiring",
    "subscription.quota",
    "subscription.rejected",
    "subscription.notice",
    "update.available",
    "proxywatch.started",
    "proxywatch.stopping",
];

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    #[default]
    Direct,
    Proxy,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: String,
    pub secret: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub route: Route,
}

pub fn validate(settings: &Settings) -> Result<()> {
    ensure!(settings.webhooks.len() <= 16, message!(too_many_webhooks));
    let mut seen = HashSet::new();
    for hook in &settings.webhooks {
        let url = Url::parse(&hook.url).ok();
        ensure!(
            hook.url.len() <= 4096
                && !hook.url.chars().any(char::is_whitespace)
                && url.is_some_and(|url| {
                    let local = url.host_str().is_some_and(|host| {
                        host == "localhost"
                            || host
                                .trim_matches(['[', ']'])
                                .parse::<IpAddr>()
                                .is_ok_and(|ip| ip.is_loopback())
                    });
                    url.has_host()
                        && url.port() != Some(0)
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                        && (url.scheme() == "https" || (url.scheme() == "http" && local))
                        && seen.insert(url)
                }),
            message!(webhook_url)
        );
        ensure!(
            !hook.secret.trim().is_empty()
                && hook.secret.len() <= 512
                && !hook.secret.chars().any(char::is_control),
            message!(webhook_secret)
        );
        ensure!(
            hook.events.len() <= EVENTS.len()
                && hook
                    .events
                    .iter()
                    .enumerate()
                    .all(|(i, kind)| EVENTS.contains(&kind.as_str())
                        && !hook.events[..i].contains(kind)),
            message!(webhook_events)
        );
    }
    Ok(())
}

pub fn event(settings: &Settings, kind: &str, at: u64, data: Value) -> Value {
    let bytes = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new())
        .expect("OS random source unavailable")
        .expose();
    let id = uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string();
    json!({"id":id,"type":kind,"at":at,"instance":settings.instance_name,"data":data})
}

// Only explicitly selected fields are public. Never serialize a stored Event, Metadata or Settings
// into SSE, the delivery queue or a webhook body.
fn label(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.contains("://") && crate::subscription::valid_node_name(s))
}

pub fn from_history(settings: &Settings, entry: &Event) -> Vec<Value> {
    let mut events = Vec::new();
    let mut emit = |kind: &str, data: Value| events.push(event(settings, kind, entry.at, data));
    let from = label(entry.from.as_deref());
    let to = label(entry.to.as_deref());
    match entry.kind.as_str() {
        kind if kind.starts_with("intercept.") && EVENTS.contains(&kind) => {
            let mut data = json!({"checks":entry.intercept_checks});
            if let Some(issue) = entry.firewall {
                data["firewall"] = json!(issue);
            }
            emit(kind, data);
        }
        kind @ ("internet.down" | "internet.up") => emit(kind, json!({})),
        kind @ ("switch" | "failback" | "outage" | "recovery") => {
            let kind = match kind {
                "switch" => "route.switched",
                "failback" => "route.failback",
                "outage" => "route.outage",
                _ => "route.recovered",
            };
            emit(
                kind,
                json!({"from":from,"to":to,"available":entry.available,"total":entry.total}),
            );
        }
        kind @ ("route.direct" | "route.proxy" | "route.blocked") => {
            emit(kind, json!({"direct":entry.main_direct, "to":to}));
        }
        "update_available" => {
            if let Some(tag) = entry
                .release
                .as_deref()
                .filter(|tag| crate::update::newer(tag))
            {
                emit("update.available", json!({"version": tag}));
            }
        }
        "service_route" => {
            let kind =
                if entry.to.is_none() && !entry.service_direct && !entry.service_direct_bypass {
                    "service.outage"
                } else {
                    "service.route.switched"
                };
            emit(
                kind,
                json!({"service":label(entry.service.as_deref()),"from":from,"to":to,
                "direct":entry.service_direct,"was_direct":entry.service_was_direct,
                "direct_bypass":entry.service_direct_bypass,
                "was_direct_bypass":entry.service_was_direct_bypass}),
            );
        }
        kind @ ("subscription_updated"
        | "subscription_expiring"
        | "subscription_quota"
        | "subscription_rejected"
        | "subscription_notice") => {
            let kind = kind.replacen('_', ".", 1);
            let mut data = json!({"threshold":entry.threshold});
            if let Some(meta) = &entry.subscription {
                data["expire_at"] = json!(meta.expire_at);
                data["used_bytes"] = json!(meta.used_bytes);
                data["total_bytes"] = json!(meta.total_bytes);
                data["refill_at"] = json!(meta.refill_at);
                data["hwid_limit"] = json!(meta.hwid_limit);
                data["hwid_max_devices_reached"] = json!(meta.hwid_max_devices_reached);
                data["hwid_not_supported"] = json!(meta.hwid_not_supported);
            }
            emit(&kind, data);
        }
        _ => {}
    }
    for (name, up) in &entry.changes {
        if let Some(name) = label(Some(name)) {
            if *up {
                emit("node.up", json!({"node":name}));
            } else {
                emit(
                    "node.down",
                    json!({"node":name,"failure_stage":entry.failure_stages.get(name)}),
                );
            }
        }
    }
    events
}

const PROTOCOLS: [&str; 3] = ["http", "socks5", "mixed"];

pub fn current_endpoints(settings: &Settings) -> Vec<Value> {
    PROTOCOLS
        .into_iter()
        .zip(settings.ports())
        .filter_map(|(protocol, port)| {
            let port = port?;
            Some(json!({
                "protocol": protocol,
                "address": settings.listen_address,
                "port": port,
                "auth_required": settings.proxy_auth.is_some(),
                "temporary": false,
                "until": null
            }))
        })
        .collect()
}

fn address(endpoint: Option<&Value>) -> Option<String> {
    let endpoint = endpoint?;
    let ip = endpoint["address"].as_str()?.parse().ok()?;
    let port = u16::try_from(endpoint["port"].as_u64()?).ok()?;
    Some(SocketAddr::new(ip, port).to_string())
}

/// A handover can change the process serving a port without changing its address.
/// An ordinary first start establishes a baseline without reporting a move.
pub fn endpoints(
    settings: &Settings,
    previous: &mut Vec<Value>,
    now: u64,
    handover: Option<bool>,
) -> Vec<Value> {
    let mut current = current_endpoints(settings);
    if handover == Some(false) {
        for listener in &mut current {
            listener["temporary"] = json!(true);
        }
    }
    let mut changes = Vec::new();
    if !previous.is_empty() || handover.is_some() {
        for protocol in PROTOCOLS {
            let old = previous.iter().find(|p| p["protocol"] == protocol);
            let new = current.iter().find(|p| p["protocol"] == protocol);
            if old == new && (handover.is_none() || new.is_none()) {
                continue;
            }
            let reason = if handover.is_some() {
                "handover"
            } else if old.is_some_and(|p| p["temporary"] == true) {
                "restored"
            } else {
                "configuration"
            };
            changes.push(event(
                settings,
                "endpoint.changed",
                now,
                json!({
                    "protocol": protocol,
                    "old": address(old),
                    "new": address(new),
                    "temporary": new.is_some_and(|p| p["temporary"] == true),
                    "reason": reason,
                    "until": null,
                    "auth_required": new.map(|p| &p["auth_required"])
                }),
            ));
        }
    }
    *previous = current;
    changes
}

#[cfg(test)]
#[path = "../tests/unit/webhooks.rs"]
mod tests;
