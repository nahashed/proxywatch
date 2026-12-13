use crate::{
    profile::validate_outbound, runtime_text::message, storage::ProxyAuth, subscription::Node,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

#[cfg(test)]
pub fn private_config(
    node: &Node,
    http_port: Option<u16>,
    socks_port: Option<u16>,
) -> Result<Value> {
    listener_config(node, http_port, socks_port, None)
}

pub fn listener_config(
    node: &Node,
    http_port: Option<u16>,
    socks_port: Option<u16>,
    auth: Option<&ProxyAuth>,
) -> Result<Value> {
    ensure!(
        http_port != Some(0) && socks_port != Some(0) && http_port != socks_port,
        message!(distinct_local_ports)
    );
    validate_outbound(&node.outbound)?;
    let mut outbound = node.outbound.clone();
    outbound["tag"] = json!("selected");
    let mut inbounds = Vec::new();
    let mut tags = Vec::new();
    if let Some(port) = http_port {
        tags.push("http");
        inbounds.push(json!({"tag": "http", "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}}));
    }
    if let Some(port) = socks_port {
        tags.push("socks");
        let mode = if auth.is_some() { "password" } else { "noauth" };
        inbounds.push(json!({"tag": "socks", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth":mode, "udp": false}}));
    }
    if let Some(auth) = auth {
        for inbound in &mut inbounds {
            inbound["settings"]["accounts"] = json!([{"user":auth.username, "pass":auth.password}]);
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
