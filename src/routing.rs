mod bypass;
pub(crate) mod list;
pub use bypass::DirectBypass;

use crate::{
    runtime_text::message,
    storage::{MAX_DIAGNOSTIC_INTERVAL_SECONDS, Settings},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashSet, net::IpAddr, path::Path};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultRoute {
    #[default]
    Proxy,
    Direct,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Routing {
    pub default: DefaultRoute,
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    pub block: Vec<String>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<ServiceListen>,
    pub name: String,
    pub check_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_check: Option<crate::storage::ServiceVolume>,
    pub interval_seconds: u64,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub own_route: bool,
    #[serde(default)]
    pub fixed_node: Option<String>,
    #[serde(default)]
    pub node_filter: crate::node_filter::NodeFilter,
    #[serde(default)]
    pub allow_direct: bool,
    #[serde(default)]
    pub allow_direct_bypass: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceListen {
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
}

impl Service {
    pub fn listeners(&self) -> impl Iterator<Item = (&'static str, u16)> {
        let ports = self.listen.unwrap_or_default();
        [("http", ports.http_port), ("socks", ports.socks_port)]
            .into_iter()
            .filter_map(|(protocol, port)| Some((protocol, port?)))
    }
}

// Public ports stay bound across reloads even when service indices change.
pub(crate) const SERVICE_INBOUND: &str = "service-in-";

pub(crate) fn inbound_tag(port: u16) -> String {
    format!("{SERVICE_INBOUND}{port}")
}

pub fn blocked_only(settings: &Settings) -> Result<Routing> {
    let proxy = vec![
        "geosite:ru-blocked".to_owned(),
        "geoip:ru-blocked".to_owned(),
    ];
    Matches::parse(settings, &proxy, false)?;
    Ok(Routing {
        default: DefaultRoute::Direct,
        proxy,
        direct: Vec::new(),
        block: settings.routing.block.clone(),
    })
}

fn valid_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.parse::<IpAddr>().is_err()
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

pub(crate) fn valid_geo(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('!')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!'))
}

pub(crate) const PRIVATE_NETWORKS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub(crate) fn valid_network(value: &str) -> bool {
    let (ip, mask) = value
        .split_once('/')
        .map_or((value, None), |(ip, mask)| (ip, Some(mask)));
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return false;
    };
    mask.is_none_or(|mask| {
        mask.bytes().all(|b| b.is_ascii_digit())
            && mask
                .parse::<u8>()
                .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
    })
}

fn valid_ports(value: &str) -> bool {
    let port = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|&n| n > 0 && s.bytes().all(|b| b.is_ascii_digit()))
    };
    value.split(',').all(|part| match part.split_once('-') {
        Some((a, b)) => port(a).zip(port(b)).is_some_and(|(a, b)| a <= b),
        None => port(part).is_some(),
    })
}

// Catch malformed group and class delimiters when editing settings. Xray's
// Go regexp compiler remains authoritative for the pattern syntax.
fn balanced_pattern(value: &str) -> bool {
    let mut depth = 0;
    let mut class = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ']' if class => class = false,
            _ if class => continue,
            '[' => class = true,
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => return false,
            _ => {}
        }
    }
    !escaped && !class && depth == 0 && !value.starts_with(['*', '+', '?']) && !value.contains("[]")
}

#[derive(Default)]
struct Matches<'a> {
    domains: Vec<&'a str>,
    ips: Vec<&'a str>,
    ports: Vec<&'a str>,
}

impl<'a> Matches<'a> {
    fn parse(settings: &Settings, items: &'a [String], service: bool) -> Result<Self> {
        let mut result = Self::default();
        let mut geosite = false;
        let mut geoip = false;
        ensure!(items.len() <= 512, message!(invalid_route_rule));
        for item in items {
            ensure!(
                item.len() <= 1024
                    && !item.chars().any(char::is_control)
                    && item.trim() == item
                    && !item.contains("://"),
                message!(invalid_route_rule)
            );
            if valid_network(item) {
                result.ips.push(item);
                continue;
            }
            let (kind, value) = item.split_once(':').unwrap_or_default();
            ensure!(!value.is_empty(), message!(invalid_route_rule));
            match kind {
                "domain" | "full" if valid_domain(value) => result.domains.push(item),
                "keyword" if !value.chars().any(char::is_whitespace) => result.domains.push(item),
                "regexp" if balanced_pattern(value) => result.domains.push(item),
                "geosite" if value.split('@').all(valid_geo) => {
                    geosite = true;
                    result.domains.push(item);
                }
                "geoip" if valid_geo(value) => {
                    geoip = true;
                    result.ips.push(item);
                }
                "port" if !service && valid_ports(value) => result.ports.push(value),
                _ => anyhow::bail!(message!(invalid_route_rule)),
            }
        }
        for (needed, name) in [(geosite, "geosite.dat"), (geoip, "geoip.dat")] {
            if needed {
                ensure!(
                    settings
                        .geo_update
                        .as_ref()
                        .is_some_and(|config| config.supplies(name))
                        || settings.geo_dir.as_deref().is_some_and(|dir| {
                            let path = Path::new(dir).join(name);
                            path.is_absolute()
                                && path.is_file()
                                && std::fs::File::open(path).is_ok()
                        }),
                    message!(invalid_geo_dir)
                );
            }
        }
        Ok(result)
    }

    // Xray ANDs different fields in a rule. Emit one rule per field to make
    // the user's list an OR across domains, address ranges and ports.
    fn append(self, rules: &mut Vec<Value>, base: &Value) {
        if !self.domains.is_empty() {
            let mut rule = base.clone();
            rule["domain"] = json!(self.domains);
            rules.push(rule);
        }
        if !self.ips.is_empty() {
            let mut rule = base.clone();
            rule["ip"] = json!(self.ips);
            rules.push(rule);
        }
        if !self.ports.is_empty() {
            let mut rule = base.clone();
            rule["port"] = json!(self.ports.join(","));
            rules.push(rule);
        }
    }
}

pub(crate) fn validate_pins(settings: &Settings) -> Result<()> {
    if let Some(main) = &settings.fixed_node {
        ensure!(
            settings
                .services
                .iter()
                .filter_map(|service| service.fixed_node.as_ref())
                .all(|node| node == main),
            message!(conflicting_pins)
        );
    }
    Ok(())
}

pub fn validate(settings: &Settings) -> Result<()> {
    ensure!(
        !settings.allow_direct || !settings.internet_check_urls.is_empty(),
        message!(direct_requires_checks)
    );
    if let Some(exit) = &settings.direct_bypass {
        exit.validate(settings)?;
    }
    if let Some(dir) = &settings.geo_dir {
        ensure!(
            Path::new(dir).is_absolute() && Path::new(dir).is_dir(),
            message!(invalid_geo_dir)
        );
    }
    for items in [
        &settings.routing.block,
        &settings.routing.proxy,
        &settings.routing.direct,
    ] {
        Matches::parse(settings, items, false)?;
    }
    let mut names = HashSet::new();
    let mut ports: HashSet<_> = settings.ports().into_iter().flatten().collect();
    ensure!(settings.services.len() <= 16, message!(invalid_service));
    for service in &settings.services {
        ensure!(
            crate::subscription::valid_node_name(&service.name)
                && service.name.trim() == service.name
                && service.name.chars().count() <= 64
                && !service.name.contains("://")
                && names.insert(service.name.to_lowercase())
                && (1..=MAX_DIAGNOSTIC_INTERVAL_SECONDS).contains(&service.interval_seconds)
                && !service.check_url.chars().any(char::is_control)
                && reqwest::Url::parse(&service.check_url).is_ok_and(|url| matches!(
                    url.scheme(),
                    "http" | "https"
                ) && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()),
            message!(invalid_service)
        );
        if service.listen.is_some() {
            ensure!(
                service.own_route && service.listeners().next().is_some(),
                message!(invalid_service_listen)
            );
            ensure!(
                service
                    .listeners()
                    .all(|(_, port)| port != 0 && ports.insert(port)),
                message!(different_ports)
            );
        }
        ensure!(
            service
                .fixed_node
                .as_deref()
                .is_none_or(|node| service.own_route
                    && crate::subscription::valid_node_name(node)
                    && !settings.excluded_nodes.iter().any(|n| n == node))
                && (!service.allow_direct || service.own_route)
                && (!service.own_route || !service.domains.is_empty() || service.listen.is_some()),
            message!(invalid_service_domains)
        );
        ensure!(
            !service.allow_direct_bypass || (settings.direct_bypass.is_some() && service.own_route),
            message!(service_needs_bypass)
        );
        Matches::parse(settings, &service.domains, true)?;
    }
    Ok(())
}

pub(crate) fn service_tag(index: usize) -> String {
    format!("svc-{index}")
}

pub(crate) fn configure(
    settings: &Settings,
    tags: &[String],
    rules: &mut Vec<Value>,
    outbounds: &mut Vec<Value>,
) -> Result<Vec<Value>> {
    validate(settings)?;
    let balancer =
        |name: &str| json!({"tag":name,"selector":["block"],"strategy":{"type":"random"}});
    let proxy = |name: &str| json!({"type":"field","inboundTag":tags,"balancerTag":name});
    let outbound = |name: &str| json!({"type":"field","inboundTag":tags,"outboundTag":name});
    let mut balancers = vec![balancer("main")];
    let routing = &settings.routing;
    let mut block = outbound("block");
    let mut all_tags = tags.to_vec();
    all_tags.extend(
        settings
            .service_listeners()
            .map(|(_, port)| inbound_tag(port)),
    );
    block["inboundTag"] = json!(all_tags);
    Matches::parse(settings, &routing.block, false)?.append(rules, &block);
    for (index, service) in settings
        .services
        .iter()
        .enumerate()
        .filter(|(_, s)| s.own_route)
    {
        let name = service_tag(index);
        balancers.push(balancer(&name));
        let dedicated: Vec<_> = service
            .listeners()
            .map(|(_, port)| inbound_tag(port))
            .collect();
        if !dedicated.is_empty() {
            rules.push(json!({"type":"field","inboundTag":dedicated,"balancerTag":name}));
        }
        Matches::parse(settings, &service.domains, true)?.append(rules, &proxy(&name));
    }
    Matches::parse(settings, &routing.proxy, false)?.append(rules, &proxy("main"));
    Matches::parse(settings, &routing.direct, false)?.append(rules, &outbound("direct"));
    let mut default = match routing.default {
        DefaultRoute::Proxy => proxy("main"),
        DefaultRoute::Direct => outbound("direct"),
    };
    default["ruleTag"] = json!("main");
    rules.push(default);
    let plain = settings.allow_direct
        || routing.default == DefaultRoute::Direct
        || !routing.direct.is_empty()
        || settings.services.iter().any(|s| s.allow_direct);
    if plain || settings.direct_bypass.is_some() {
        // A default direct route or a domain that resolves locally must not
        // grant access to private networks without an explicit IP rule.
        let explicit: Vec<_> = routing
            .direct
            .iter()
            .filter(|ip| valid_network(ip))
            .collect();
        let mut limits = Vec::new();
        if !explicit.is_empty() {
            limits.push(json!({"action":"allow","ip":explicit}));
        }
        limits.push(json!({"action":"block","ip":PRIVATE_NETWORKS}));
        if let Some(exit) = &settings.direct_bypass {
            exit.configure(&limits, rules, outbounds);
        }
        if plain {
            outbounds.push(json!({"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIP","finalRules":limits}}));
        }
    }
    Ok(balancers)
}

#[cfg(test)]
#[path = "../tests/unit/routing.rs"]
mod tests;
