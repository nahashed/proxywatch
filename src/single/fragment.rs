use crate::{
    runtime_text::{NodeResult, message, node_error, require},
    storage::{EngineMode, Settings},
    subscription::{Node, SkippedNode, Subscription},
};
use serde_json::{Value, json};

// The last dependency is the only server reached over the physical link.
// A second XHTTP download path can open its own connection without this dialer.
fn target(node: &Node) -> NodeResult<String> {
    let hops = node.validated_hops(EngineMode::Single)?;
    let first = &hops[hops.len() - 1];
    let stream = &first["streamSettings"];
    require!(
        matches!(stream["security"].as_str(), Some("tls" | "reality"))
            && stream["network"] != "hysteria"
            && stream.pointer("/xhttpSettings/downloadSettings").is_none()
            && stream
                .pointer("/xhttpSettings/extra/downloadSettings")
                .is_none(),
        node_fragment_transport
    );
    let key = match first["protocol"].as_str() {
        Some("vmess" | "vless") => "vnext",
        Some("trojan" | "shadowsocks") => "servers",
        _ => return Err(node_error!(node_fragment_transport)),
    };
    let server = &first["settings"][key][0];
    let host = server["address"]
        .as_str()
        .ok_or_else(|| node_error!(missing_node_address))?;
    let port = &server["port"];
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

// This private dialer is never a routing target. Pin its destination to the
// validated server as an additional guard against forwarding client traffic.
pub(crate) fn dialer(node: &Node, tag: &str) -> NodeResult<Value> {
    Ok(json!({"tag":tag,"protocol":"freedom","settings":{
        "redirect":target(node)?,
        "fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}
    }}))
}

pub(crate) fn validate_manual(settings: &Settings, nodes: &[Node]) -> anyhow::Result<()> {
    for name in settings.node_bypass.keys() {
        if let Some(node) = nodes.iter().find(|node| &node.name == name) {
            target(node)?;
        } else if settings.subscription_url.is_empty() {
            anyhow::bail!(message!(node_fragment_missing));
        }
    }
    Ok(())
}

// Filter the working copy only. The raw profile remains available in the
// subscription cache if the operator removes the setting while offline.
pub(crate) fn filter(settings: &Settings, data: &mut Subscription) {
    if settings.node_bypass.is_empty() {
        return;
    }
    if settings
        .node_bypass
        .keys()
        .any(|name| !data.nodes.iter().any(|node| &node.name == name))
    {
        eprintln!("{}", message!(node_fragment_missing));
    }
    let skipped: std::collections::BTreeSet<_> = data
        .skipped
        .iter()
        .filter_map(|entry| match entry {
            SkippedNode::Entry { index, .. } | SkippedNode::Notice { index, .. } => Some(*index),
            _ => None,
        })
        .collect();
    let mut index = 0;
    data.nodes.retain(|node| {
        index += 1;
        while skipped.contains(&index) {
            index += 1;
        }
        if settings.node_bypass.contains_key(&node.name)
            && let Err(reason) = target(node)
        {
            data.skipped.push(SkippedNode::Entry { index, reason });
            return false;
        }
        true
    });
}
