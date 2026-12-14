use super::*;
use crate::{share_link, storage::EngineMode};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    #[default]
    Auto,
    Mihomo,
    XrayJson,
    Links,
}

fn link_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| {
        !line.is_empty()
            && !line.starts_with('#')
            && !line.starts_with("happ://routing/")
            && !line.starts_with("://autorouting/")
    })
}

fn is_links(text: &str) -> bool {
    link_lines(text).any(|line| {
        line.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty() && scheme.bytes().all(|c| c.is_ascii_alphanumeric())
        })
    })
}

pub(super) fn parse_body(bytes: &[u8], format: Format, mode: EngineMode) -> Result<Subscription> {
    ensure!(bytes.len() <= MAX_BYTES, message!(subscription_size));
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!(message!(subscription_format)))?
        .trim_start_matches('\u{feff}')
        .trim();
    let decoded;
    let mut content = text;
    if matches!(format, Format::Auto | Format::Links)
        && !text.contains([':', '{', '['])
        && let Some(plain) = share_link::decode_base64(&text.split_whitespace().collect::<String>())
    {
        decoded = plain;
        content = decoded.trim_start_matches('\u{feff}').trim();
    }
    if format == Format::Links || (format == Format::Auto && is_links(content)) {
        return links(content);
    }
    if format == Format::XrayJson || (format == Format::Auto && content.starts_with(['{', '['])) {
        match serde_json::from_str::<Value>(content) {
            Ok(value) if format == Format::XrayJson || value.get("proxies").is_none() => {
                return xray(value, mode);
            }
            _ if format == Format::XrayJson => anyhow::bail!(message!(subscription_format)),
            _ => (),
        }
    }
    parse(content.as_bytes())
}

fn xray(mut document: Value, mode: EngineMode) -> Result<Subscription> {
    let profiles = match document {
        Value::Array(profiles) => profiles,
        Value::Object(_) if document["outbounds"].is_array() => vec![document.take()],
        _ => anyhow::bail!(message!(subscription_format)),
    };
    inventory(
        profiles
            .into_iter()
            .enumerate()
            .map(|(index, profile)| xray_node(profile, index + 1, mode)),
    )
}

fn xray_node(mut profile: Value, index: usize, mode: EngineMode) -> NodeResult<Node> {
    let name = match profile.get("remarks") {
        None | Some(Value::Null) => format!("Xray #{index}"),
        Some(Value::String(text)) if valid_node_name(text) && !text.contains("://") => text.clone(),
        _ => return Err(node_error!(invalid_node_name)),
    };
    let outbounds = profile
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| node_error!(unsupported_outbound))?;
    let selected = outbounds
        .iter()
        .position(|out| out["tag"] == "proxy")
        .or_else(|| {
            outbounds.iter().position(|out| {
                !matches!(
                    out["protocol"].as_str(),
                    Some("freedom" | "blackhole" | "dns")
                )
            })
        })
        .ok_or_else(|| node_error!(unsupported_outbound))?;
    let mut hops = Vec::new();
    let mut next = Some(selected);
    while let Some(index) = next {
        require!(hops.len() < MAX_HOPS, chained_proxy);
        // Consuming each outbound also makes cycles fail lookup.
        let mut hop = outbounds[index].take();
        if hop.pointer("/streamSettings/sockopt").is_some()
            && let Some(tag) = hop.get("tag")
        {
            require!(
                outbounds.iter().all(|out| out.get("tag") != Some(tag)),
                chained_proxy
            );
        }
        let dialer = normalize(&mut hop)?;
        next = if let Some(tag) = dialer {
            require!(mode == EngineMode::Single, chained_proxy);
            let mut targets = outbounds
                .iter()
                .enumerate()
                .filter(|(_, out)| out["tag"] == tag);
            let (index, _) = targets.next().ok_or_else(|| node_error!(chained_proxy))?;
            require!(targets.next().is_none(), chained_proxy);
            Some(index)
        } else {
            None
        };
        hops.push(hop);
    }
    let outbound = if hops.len() == 1 {
        hops.remove(0)
    } else {
        Value::Array(hops)
    };
    Ok(Node { name, outbound })
}

const MAX_HOPS: usize = 8;

impl Node {
    // A single object retains the original cache format. In a chain the exit
    // comes first and the last hop is the one we connect to on the wire.
    pub(crate) fn validated_hops(&self, mode: EngineMode) -> NodeResult<&[Value]> {
        let hops = match &self.outbound {
            Value::Array(hops) => {
                require!(
                    mode == EngineMode::Single && (2..=MAX_HOPS).contains(&hops.len()),
                    chained_proxy
                );
                hops.as_slice()
            }
            outbound => std::slice::from_ref(outbound),
        };
        for hop in hops {
            validate_outbound(hop)?;
        }
        Ok(hops)
    }
}

fn normalize(outbound: &mut Value) -> NodeResult<Option<String>> {
    require!(outbound.get("proxySettings").is_none(), chained_proxy);
    let dialer = if let Some(stream) = outbound
        .get_mut("streamSettings")
        .and_then(Value::as_object_mut)
        && let Some(options) = stream.remove("sockopt")
    {
        let options = options
            .as_object()
            .ok_or_else(|| node_error!(chained_proxy))?;
        require!(options.len() == 1, chained_proxy);
        let target = options
            .get("dialerProxy")
            .and_then(Value::as_str)
            .filter(|target| !target.trim().is_empty())
            .ok_or_else(|| node_error!(chained_proxy))?;
        Some(target.to_owned())
    } else {
        None
    };
    // Panels often serialize explicit defaults. Normalize only disabled flags.
    if let Some(tls) = outbound
        .pointer_mut("/streamSettings/tlsSettings")
        .and_then(Value::as_object_mut)
        && tls.get("allowInsecure") == Some(&Value::Bool(false))
    {
        tls.remove("allowInsecure");
    }
    if let Some(fields) = outbound.as_object_mut() {
        fields.remove("tag");
    }
    validate_outbound(outbound)?;
    Ok(dialer)
}

fn links(content: &str) -> Result<Subscription> {
    ensure!(is_links(content), message!(subscription_format));
    parse_proxies(link_lines(content).map(share_link::parse))
}

pub(super) fn link_node(link: &str) -> NodeResult<Node> {
    convert(&share_link::parse(link)?)
}

fn inventory(entries: impl Iterator<Item = NodeResult<Node>>) -> Result<Subscription> {
    let mut result = Subscription {
        metadata: None,
        nodes: Vec::new(),
        skipped: Vec::new(),
    };
    let mut names = HashSet::new();
    for (index, entry) in entries.enumerate() {
        ensure!(index < 512, message!(subscription_node_limit));
        match entry.and_then(|node| {
            require!(names.insert(node.name.clone()), duplicate_node);
            Ok(node)
        }) {
            Ok(node) => result.push_node(node, index + 1),
            Err(reason) => result.skipped.push(SkippedNode::Entry {
                index: index + 1,
                reason,
            }),
        }
    }
    Ok(result)
}

#[cfg(test)]
#[path = "../../tests/unit/formats.rs"]
mod tests;
