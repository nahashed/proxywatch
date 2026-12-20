use super::{Intercept, PORTS, Scope};
use crate::{routing, storage::Settings};
use serde_json::{Value, json};

// Keep FakeDNS and the packet filter on the same set of destinations.
// Check-only services and explicit direct rules must not opt a domain in.
pub(crate) fn rules(settings: &Settings) -> Vec<&str> {
    settings
        .routing
        .block
        .iter()
        .chain(
            settings
                .services
                .iter()
                .filter(|s| s.own_route)
                .flat_map(|s| &s.domains),
        )
        .chain(&settings.routing.proxy)
        .map(String::as_str)
        .collect()
}

pub(super) const DNS_NAME: &str = "probe.proxywatch.invalid";
pub(super) const DNS_ANSWER: &str = "192.0.2.1";
pub(super) const ORIGIN: &str = "127.0.0.2";
pub(crate) const CONTROL: &str = "probe-gateway";

fn families(intercept: &Intercept) -> impl Iterator<Item = (&'static str, &'static str)> {
    std::iter::once(("127.0.0.1", "4")).chain(intercept.uses_ipv6().then_some(("::1", "6")))
}

fn transparent(tag: &str, address: &str, port: u16, network: &str) -> Value {
    json!({
        "tag":tag, "listen":address, "port":port, "protocol":"dokodemo-door",
        "settings":{"network":network,"followRedirect":true},
        "streamSettings":{"sockopt":{"tproxy":"tproxy","v6only":address=="::1"}}
    })
}

fn data_ports(intercept: &Intercept) -> impl Iterator<Item = (&'static str, u16)> {
    [("tcp", PORTS[0]), ("udp", PORTS[1])]
        .into_iter()
        .take(if intercept.udp { 2 } else { 1 })
}

pub(crate) fn dispatch(
    intercept: &Intercept,
    tags: &mut Vec<String>,
    rules: &mut Vec<Value>,
    exits: &mut Vec<Value>,
) {
    // All data inbounds share the main selectors, including service pins,
    // blackholes and failover overrides. DNS never enters these selectors.
    for (_, family) in families(intercept) {
        for (network, _) in data_ports(intercept) {
            tags.push(format!("gateway{family}-{network}"));
        }
    }
    // Only the private, authenticated probe can reach the loopback responder.
    // Reserve its address before user routing rules, even explicit exemptions.
    let destination = format!("{ORIGIN}/32");
    let port = PORTS[0].to_string();
    rules.push(
        json!({"type":"field","inboundTag":[CONTROL],"source":["127.0.0.1/32"],
        "ip":[destination],"network":"tcp","port":port,"outboundTag":"gateway-check"}),
    );
    rules.push(json!({"type":"field","ip":[destination],"port":port,"outboundTag":"block"}));
    exits.push(json!({"tag":"gateway-check","protocol":"freedom","settings":{
        "redirect":format!("{ORIGIN}:{port}"), "finalRules":[{"action":"allow","ip":[destination]}]
    }}));
    if intercept.scope != Scope::Selected {
        return;
    }
    rules.push(json!({"type":"field","inboundTag":["gateway4-dns"],"outboundTag":"gateway-dns"}));
    exits.push(json!({"tag":"gateway-dns","protocol":"dns"}));
    // Internal resolver requests otherwise fall through to the first
    // outbound (blackhole). A LAN resolver may itself have a private IP.
    rules.push(json!({"type":"field","inboundTag":["gateway-resolver"],"port":"53","outboundTag":"gateway-upstream"}));
    exits.push(json!({"tag":"gateway-upstream","protocol":"freedom"}));
}

pub(crate) fn configure(settings: &Settings, intercept: &Intercept, config: &mut Value) {
    let inbound = config["inbounds"].as_array_mut().unwrap();
    for (address, family) in families(intercept) {
        for (network, port) in data_ports(intercept) {
            let tag = format!("gateway{family}-{network}");
            let mut listener = transparent(&tag, address, port, network);
            listener["sniffing"] = match intercept.scope {
                Scope::Selected => json!({"enabled":true,"destOverride":["fakedns"]}),
                Scope::All => {
                    let protocols = if network == "tcp" {
                        json!(["http", "tls"])
                    } else {
                        json!(["quic"])
                    };
                    json!({"enabled":true,"destOverride":protocols,"routeOnly":true})
                }
            };
            inbound.push(listener);
        }
    }
    if intercept.scope != Scope::Selected {
        return;
    }
    // UDP and LAN IPv6 DNS share this bounded, loopback-only backend.
    let upstream = intercept
        .dns
        .unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
    inbound.push(json!({
        "tag":"gateway4-dns", "protocol":"dokodemo-door",
        "listen":"127.0.0.1", "port":PORTS[2],
        "settings":{"network":"tcp","address":upstream,"port":53}
    }));
    let domains = rules(settings)
        .into_iter()
        .filter(|item| {
            !routing::valid_network(item)
                && !item.starts_with("geoip:")
                && !item.starts_with("port:")
        })
        .collect::<Vec<_>>();
    let mut servers = Vec::new();
    if !domains.is_empty() {
        // FakeDNS must never answer an ordinary lookup. Keep fallback on a
        // match enabled so a direct exit can resolve the real destination.
        servers.push(json!({"address":"fakedns","domains":domains,"skipFallback":true}));
    }
    servers.push(
        intercept
            .dns
            .map_or_else(|| json!("localhost"), |ip| json!({"address":ip,"port":53})),
    );
    config["dns"] = json!({"tag":"gateway-resolver","servers":servers,
        "hosts":{(format!("full:{DNS_NAME}")): DNS_ANSWER}});
    let capacity = if crate::ENTWARE { 4096 } else { 65535 };
    let mut pools = vec![json!({"ipPool":"198.18.0.0/15","poolSize":capacity})];
    if intercept.uses_ipv6() {
        pools.push(json!({"ipPool":"fc00::/18","poolSize":capacity}));
    } else {
        config["dns"]["queryStrategy"] = json!("UseIPv4");
    }
    config["fakedns"] = Value::Array(pools);
}
