// All inputs converge on one restricted, userspace-only Xray configuration.
// Never interpolate data from an untrusted profile into diagnostics.
mod quick;
pub(crate) use quick::{import, profile};

use super::{Node, NodeResult, json, node_error, require, validate_outbound};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashSet, net::IpAddr};

pub(super) const OPTIONS: &[&str] = &[
    "private-key",
    "ip",
    "ipv6",
    "address",
    "mtu",
    "reserved",
    "peers",
    "public-key",
    "pre-shared-key",
    "persistent-keepalive",
    "allowed-ips",
];

fn decode<const N: usize>(key: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .any(|codec| codec.decode_slice(key, &mut bytes) == Ok(N))
        .then_some(bytes)
}

fn key(value: &Value) -> Option<String> {
    decode::<32>(value.as_str()?).map(|bytes| STANDARD.encode(bytes))
}

fn list(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(s) => Some(s.split(',').map(str::trim).collect()),
        Value::Array(a) => a.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

fn reserved(value: &Value) -> Option<[u8; 3]> {
    if let Some(text) = value.as_str() {
        if !text.contains(',') {
            return decode(text);
        }
        return text
            .split(',')
            .map(|n| n.trim().parse().ok())
            .collect::<Option<Vec<_>>>()?
            .try_into()
            .ok();
    }
    serde_json::from_value(value.clone()).ok()
}

fn settings(value: &Value) -> Option<Value> {
    let mut address = Vec::new();
    for field in ["ip", "ipv6", "address"] {
        if let Some(v) = value.get(field) {
            address.extend(list(v)?);
        }
    }
    let mut config = json!({
        "secretKey":key(&value["private-key"])?,
        "noKernelTun":true,
        "address":address,
        "mtu":value.get("mtu").unwrap_or(&json!(1420)),
    });
    let mut common = value
        .get("reserved")
        .map(reserved)
        .unwrap_or(Some([0; 3]))?;
    let sources = match value.get("peers") {
        Some(list) => list.as_array()?.as_slice(),
        None => std::slice::from_ref(value),
    };
    let mut peers = Vec::new();
    for (i, peer) in sources.iter().enumerate() {
        let server = peer["server"].as_str()?;
        let port = super::port(peer)?;
        let endpoint = if server.contains(':') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
        // Xray only has a device-wide reserved field.
        if let Some(v) = peer.get("reserved") {
            let bytes = reserved(v)?;
            if bytes != common && (i != 0 || value.get("reserved").is_some()) {
                return None;
            }
            common = bytes;
        } else if value.get("reserved").is_none() && common != [0; 3] {
            return None;
        }
        let ips = match peer.get("allowed-ips") {
            Some(v) => list(v)?,
            None if sources.len() == 1 => vec!["0.0.0.0/0", "::/0"],
            None => return None,
        };
        let mut out = json!({
            "endpoint": endpoint,
            "publicKey": key(&peer["public-key"])?,
            "allowedIPs": ips,
            "keepAlive": peer.get("persistent-keepalive")
                .or_else(||value.get("persistent-keepalive")).unwrap_or(&json!(0))
        });
        if let Some(psk) = peer.get("pre-shared-key") {
            out["preSharedKey"] = json!(key(psk)?);
        }
        peers.push(out);
    }
    config["peers"] = json!(peers);
    config["reserved"] = json!(common);
    Some(config)
}

pub(super) fn node(value: &Value, name: &str) -> NodeResult<Node> {
    require!(value.get("amnezia-wg-option").is_none(), invalid_wireguard);
    let settings = settings(value).ok_or_else(|| node_error!(invalid_wireguard))?;
    let outbound = json!({"protocol":"wireguard","settings":settings});
    validate_outbound(&outbound)?;
    Ok(Node {
        name: name.to_owned(),
        outbound,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Device {
    no_kernel_tun: bool,
    secret_key: String,
    address: Vec<String>,
    mtu: u16,
    #[serde(rename = "reserved")]
    _reserved: [u8; 3],
    peers: Vec<Peer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Peer {
    endpoint: String,
    public_key: String,
    pre_shared_key: Option<String>,
    #[serde(rename = "keepAlive")]
    _keep_alive: u16,
    #[serde(rename = "allowedIPs")]
    allowed_ips: Vec<String>,
}

// Also validate the cached form. Xray passes endpoint and allowedIPs directly
// to the WireGuard configuration parser, which treats newlines as directives.
pub(crate) fn validate(outbound: &Value) -> NodeResult<()> {
    require!(outbound.get("streamSettings").is_none(), invalid_wireguard);
    let d =
        Device::deserialize(&outbound["settings"]).map_err(|_| node_error!(invalid_wireguard))?;
    let valid_key = |s: &str| STANDARD.decode_slice(s, &mut [0; 32]) == Ok(32);
    require!(
        d.no_kernel_tun
            && valid_key(&d.secret_key)
            && d.mtu >= 576
            && !d.address.is_empty()
            && !d.peers.is_empty(),
        invalid_wireguard
    );
    for local in d.address {
        require!(
            local.parse::<IpAddr>().is_ok() || local.parse::<IpNet>().is_ok(),
            invalid_wireguard
        );
    }
    let mut keys = HashSet::new();
    let mut routes = HashSet::new();
    for p in d.peers {
        require!(
            valid_key(&p.public_key)
                && keys.insert(p.public_key)
                && p.pre_shared_key.as_deref().is_none_or(valid_key)
                && !p.allowed_ips.is_empty(),
            invalid_wireguard
        );
        let (host, port, _) = crate::share_link::endpoint(&p.endpoint, false)?;
        crate::profile::host(host)?;
        require!(p.endpoint.ends_with(&format!(":{port}")), invalid_wireguard);
        for range in p.allowed_ips {
            let net = range
                .parse::<IpNet>()
                .map_err(|_| node_error!(invalid_wireguard))?;
            require!(routes.insert(net.trunc()), invalid_wireguard);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/wireguard.rs"]
mod tests;
