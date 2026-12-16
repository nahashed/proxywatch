use crate::{
    profile::validate_outbound,
    storage::{ProxyAuth, validate_ports},
    subscription::Node,
};
use anyhow::Result;
use serde_json::{Value, json};

#[cfg(test)]
pub fn private_config(
    node: &Node,
    http_port: Option<u16>,
    socks_port: Option<u16>,
) -> Result<Value> {
    listener_config(node, [http_port, socks_port, None], None, false)
}

pub fn inbound(protocol: &str, port: u16, auth: Option<&ProxyAuth>, udp: bool) -> Value {
    let mut settings = json!({});
    if matches!(protocol, "socks" | "mixed") {
        settings["auth"] = json!(if auth.is_some() { "password" } else { "noauth" });
        settings["udp"] = json!(udp);
        if udp {
            settings["ip"] = json!("127.0.0.1");
        }
    }
    if let Some(auth) = auth {
        settings["accounts"] = json!([{"user":auth.username, "pass":auth.password}]);
    }
    json!({"tag": protocol, "listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings})
}

pub fn listener_config(
    node: &Node,
    ports: [Option<u16>; 3],
    auth: Option<&ProxyAuth>,
    udp: bool,
) -> Result<Value> {
    validate_ports(ports)?;
    if !crate::subscription::device::is_bound(&node.outbound) {
        validate_outbound(&node.outbound)?;
    }
    let mut outbound = node.outbound.clone();
    outbound["tag"] = json!("selected");
    let mut inbounds = Vec::new();
    let mut tags = Vec::new();
    for (protocol, port) in ["http", "socks", "mixed"].into_iter().zip(ports) {
        if let Some(port) = port {
            tags.push(protocol);
            inbounds.push(inbound(protocol, port, auth, udp));
        }
    }
    Ok(json!({
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": [outbound],
        "routing": {"rules": [{"type":"field", "inboundTag":tags, "outboundTag":"selected"}]}
    }))
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
