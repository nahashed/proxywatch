pub(crate) mod wire;

use super::Node;
use crate::{
    runtime_text::message,
    storage::{FailureStage, Settings},
};
use anyhow::{Context, Result, ensure};
use reqwest::{Url, blocking::Client, header, redirect::Policy};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::IpAddr,
    time::{Duration, Instant},
};

pub(super) fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).ok().context(message!(invalid_doh))?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        message!(invalid_doh)
    );
    Ok(url)
}

struct Entry {
    address: Option<IpAddr>,
    expires: Instant,
}

fn lookup(client: &Client, url: &Url, host: &str, deadline: Instant) -> Option<Entry> {
    const MIME: &str = "application/dns-message";
    for kind in [wire::A, wire::AAAA] {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let response = client
            .post(url.clone())
            .timeout(remaining)
            .header(header::CONTENT_TYPE, MIME)
            .header(header::ACCEPT, MIME)
            .body(wire::question(host, kind)?)
            .send()
            .ok()?;
        let headers = response.headers();
        if !response.status().is_success()
            || !headers
                .get(header::CONTENT_TYPE)?
                .to_str()
                .ok()?
                .split(';')
                .next()?
                .trim()
                .eq_ignore_ascii_case(MIME)
        {
            return None;
        }
        let age: u32 = match headers.get(header::AGE) {
            Some(header) => header.to_str().ok()?.parse().ok()?,
            None => 0,
        };
        let mut bytes = Vec::new();
        response.take(65536).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 65535 {
            return None;
        }
        if let Some((address, ttl)) = wire::answer(&bytes, host, kind)? {
            if address.is_unspecified() || address.is_multicast() {
                return None;
            }
            return Some(Entry {
                address: Some(address),
                expires: Instant::now() + Duration::from_secs(ttl.saturating_sub(age).into()),
            });
        }
    }
    None
}

fn address_path(outbound: &Value) -> Option<&'static str> {
    match outbound["protocol"].as_str()? {
        "vless" | "vmess" => Some("/settings/vnext/0/address"),
        "trojan" | "shadowsocks" | "socks" | "http" => Some("/settings/servers/0/address"),
        "hysteria" => Some("/settings/address"),
        _ => None,
    }
}

const DOWNLOAD: [&str; 2] = [
    "/streamSettings/xhttpSettings/extra/downloadSettings",
    "/streamSettings/xhttpSettings/downloadSettings",
];

fn hostname(value: &Value) -> Option<String> {
    let name = value.as_str()?;
    name.parse::<IpAddr>()
        .is_err()
        .then(|| name.trim_end_matches('.').to_ascii_lowercase())
}

fn preserve_name(stream: &mut Value, name: &str) {
    if stream["security"] == "tls"
        && (stream["tlsSettings"].is_null() || stream["tlsSettings"].is_object())
        && stream["tlsSettings"]["serverName"].is_null()
    {
        stream["tlsSettings"]["serverName"] = Value::String(name.to_owned());
    }
}

fn peer_host(peer: &Value) -> Option<(String, u16)> {
    let (host, port, _) = crate::share_link::endpoint(peer["endpoint"].as_str()?, false).ok()?;
    Some((host.trim_end_matches('.').to_ascii_lowercase(), port))
}

fn rewrite(outbound: &mut Value, cache: &BTreeMap<String, Entry>) -> Option<()> {
    if outbound["protocol"] == "wireguard" {
        for peer in outbound["settings"]["peers"].as_array_mut()? {
            let (host, port) = peer_host(peer)?;
            if host.parse::<IpAddr>().is_err() {
                let ip = cache.get(&host)?.address?;
                peer["endpoint"] = Value::String(std::net::SocketAddr::new(ip, port).to_string());
            }
        }
        return Some(());
    }
    if super::device::is_bound(outbound) {
        return Some(());
    }
    let path = address_path(outbound)?;
    let original = hostname(outbound.pointer(path)?);
    if let Some(name) = &original {
        let address = cache.get(name)?.address?;
        *outbound.pointer_mut(path)? = Value::String(address.to_string());
        if let Some(stream) = outbound.get_mut("streamSettings") {
            preserve_name(stream, name);
        }
    }
    for path in DOWNLOAD {
        if let Some(stream) = outbound.pointer_mut(path) {
            if let Some(name) = hostname(&stream["address"]) {
                let address = cache.get(&name)?.address?;
                stream["address"] = Value::String(address.to_string());
                preserve_name(stream, &name);
            } else if stream["address"].is_null()
                && let Some(name) = &original
            {
                preserve_name(stream, name);
            }
        }
    }
    Some(())
}

pub(crate) struct Resolver {
    service: Option<(Client, Url)>,
    timeout: Duration,
    original: Vec<Node>,
    excluded: BTreeSet<String>,
    entries: BTreeMap<String, Entry>,
    pub failed: BTreeMap<String, FailureStage>,
    deadline: Option<Instant>,
}

impl Resolver {
    pub fn new(settings: &Settings) -> Result<Self> {
        let service = if let Some(raw) = &settings.resolve_doh {
            let client = Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .build()
                .ok()
                .context(message!(invalid_doh))?;
            Some((client, endpoint(raw)?))
        } else {
            None
        };
        Ok(Self {
            service,
            timeout: Duration::from_secs(settings.timeout_seconds),
            original: Vec::new(),
            excluded: settings.excluded_nodes.iter().cloned().collect(),
            entries: BTreeMap::new(),
            failed: BTreeMap::new(),
            deadline: None,
        })
    }

    pub fn next(&self) -> Option<Instant> {
        self.deadline
    }

    // Keep the provider's original names in the subscription cache, never the answers.
    pub fn replace(&mut self, nodes: &mut Vec<Node>) {
        if self.service.is_some() {
            self.original = std::mem::take(nodes);
            self.original
                .retain(|node| !self.excluded.contains(&node.name));
            self.resolve(nodes);
        }
    }

    pub fn refresh(&mut self, nodes: &mut Vec<Node>) -> Option<Vec<Node>> {
        if self.deadline? > Instant::now() {
            return None;
        }
        self.resolve(nodes)
    }

    fn resolve(&mut self, nodes: &mut Vec<Node>) -> Option<Vec<Node>> {
        let (client, url) = self.service.as_ref()?;
        let mut hosts = BTreeSet::new();
        for node in &self.original {
            let hops = node
                .outbound
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_else(|| std::slice::from_ref(&node.outbound));
            for outbound in hops {
                if outbound["protocol"] == "wireguard" {
                    for peer in outbound["settings"]["peers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        if let Some((name, _)) = peer_host(peer)
                            && name.parse::<IpAddr>().is_err()
                        {
                            hosts.insert(name);
                        }
                    }
                }
                if let Some(name) = address_path(outbound)
                    .and_then(|p| outbound.pointer(p))
                    .and_then(hostname)
                {
                    hosts.insert(name);
                }
                for path in DOWNLOAD {
                    if let Some(name) = outbound.pointer(path).and_then(|d| hostname(&d["address"]))
                    {
                        hosts.insert(name);
                    }
                }
            }
        }
        let now = Instant::now();
        self.entries
            .retain(|host, entry| entry.expires > now && hosts.contains(host));
        let missing: Vec<_> = hosts
            .into_iter()
            .filter(|host| !self.entries.contains_key(host))
            .collect();
        let deadline = now + self.timeout;
        for batch in missing.chunks(4) {
            if Instant::now() >= deadline {
                break;
            }
            std::thread::scope(|s| {
                let jobs: Vec<_> = batch
                    .iter()
                    .map(|name| {
                        std::thread::Builder::new()
                            .spawn_scoped(s, move || lookup(client, url, name, deadline))
                    })
                    .collect();
                for (name, job) in batch.iter().zip(jobs) {
                    let entry = job
                        .ok()
                        .and_then(|j| j.join().ok()?)
                        .unwrap_or_else(|| Entry {
                            address: None,
                            expires: Instant::now() + Duration::from_secs(5),
                        });
                    self.entries.insert(name.clone(), entry);
                }
            });
        }
        let retry = Instant::now() + Duration::from_secs(1);
        self.deadline = self.entries.values().map(|e| e.expires).min();
        if missing.iter().any(|name| !self.entries.contains_key(name)) {
            self.deadline = Some(self.deadline.unwrap_or(retry).min(retry));
        }
        // A zero lifetime may be used for this request but is never a cache hit.
        self.deadline = self
            .deadline
            .map(|d| if d <= Instant::now() { retry } else { d });
        let mut next = self.original.clone();
        let mut failed = BTreeMap::new();
        next.retain_mut(|node| {
            let valid = match node.outbound.as_array_mut() {
                Some(hops) => hops
                    .iter_mut()
                    .all(|hop| rewrite(hop, &self.entries).is_some()),
                None => rewrite(&mut node.outbound, &self.entries).is_some(),
            };
            if !valid {
                // A WireGuard peer is reached over UDP and has no TCP address stage.
                let stage = if node
                    .outbound
                    .get("protocol")
                    .is_some_and(|p| p == "wireguard")
                {
                    FailureStage::Handshake
                } else {
                    FailureStage::Address
                };
                failed.insert(node.name.clone(), stage);
            }
            valid
        });
        let changed = *nodes != next || self.failed != failed;
        self.failed = failed;
        changed.then(|| std::mem::replace(nodes, next))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/doh.rs"]
mod tests;
