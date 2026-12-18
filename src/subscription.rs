pub(crate) mod device;
pub(crate) mod doh;
mod formats;
mod metadata;
#[cfg(target_os = "linux")]
pub(crate) mod transport;
pub(crate) mod wireguard;
pub use formats::Format;
pub use metadata::Metadata;
#[path = "../data/mihomo-fields.rs"]
mod mihomo_fields;

use crate::i18n::Language;
use crate::profile::validate_outbound;
use crate::relay::Route;
use crate::runtime_text::{self, NodeError, NodeResult, message, node_error, require};
use crate::storage::{Paths, RefreshRoute, Settings};
use anyhow::{Context, Result, ensure};
use reqwest::{Url, blocking::Client};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, io::Read, time::Duration};

const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub outbound: Value,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Subscription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,
    pub nodes: Vec<Node>,
    pub skipped: Vec<SkippedNode>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SkippedNode {
    Entry { index: usize, reason: NodeError },
    Warning { index: usize, warning: NodeError },
    Notice { index: usize, text: String },
    Legacy(String),
}

impl SkippedNode {
    pub fn text(&self, language: Language) -> String {
        match self {
            Self::Entry { index, reason }
            | Self::Warning {
                index,
                warning: reason,
            } => match language {
                Language::En => format!(runtime_text::en::text!(skipped_node), index, reason.en),
                Language::Ru => format!(runtime_text::ru::text!(skipped_node), index, reason.ru),
            },
            Self::Notice { text, .. } => node_error!(panel_notice, text).text(language).to_owned(),
            Self::Legacy(text) => text.clone(),
        }
    }
}

pub struct PanelNotices(pub Vec<String>, pub Option<Metadata>);

impl std::fmt::Debug for PanelNotices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::fmt::Display for PanelNotices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str(message!(hwid_rejected));
        }
        formatter.write_str(&message!(panel_notice, self.0.join(" · ")))
    }
}

impl std::error::Error for PanelNotices {}

impl Subscription {
    fn push_node(&mut self, node: Node, index: usize) {
        self.skipped.extend(
            crate::profile::warnings(&node.outbound)
                .into_iter()
                .map(|warning| SkippedNode::Warning { index, warning }),
        );
        self.nodes.push(node);
    }

    pub(crate) fn from_manual(nodes: Vec<Node>) -> Self {
        let mut result = Self {
            metadata: None,
            nodes: Vec::new(),
            skipped: Vec::new(),
        };
        for (i, node) in nodes.into_iter().enumerate() {
            result.push_node(node, i + 1);
        }
        result
    }

    // Provider messages describe the last refresh, not the cached proxy inventory.
    pub fn take_notices(&mut self) -> Vec<String> {
        let mut notices = Vec::new();
        self.skipped.retain(|entry| {
            if let SkippedNode::Notice { text, .. } = entry {
                notices.push(text.clone());
                false
            } else {
                true
            }
        });
        notices
    }
}

pub fn subscription_url(address: &str, hwid: bool) -> Result<Url> {
    let url =
        Url::parse(address).map_err(|_| anyhow::anyhow!(message!(invalid_subscription_url)))?;
    ensure!(
        matches!(url.scheme(), "https" | "http")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        message!(subscription_url_credentials)
    );
    ensure!(!hwid || url.scheme() == "https", message!(hwid_https));
    Ok(url)
}

type Download = reqwest::blocking::Response;

fn fetch(address: &str, settings: &Settings, route: Option<Route>) -> Result<Download> {
    let hwid = &settings.subscription_hwid;
    let url = subscription_url(address, hwid.enabled())?;
    let builder = || {
        Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20))
            .user_agent(
                settings
                    .subscription_user_agent
                    .as_deref()
                    .unwrap_or(DEFAULT_AGENT),
            )
            .referer(false)
            .redirect(crate::subscription_hwid::redirect_policy(hwid.enabled()))
    };
    let mut client = builder();
    if let Some(route) = route {
        let endpoint = match (route.http.or(route.mixed), route.socks) {
            (Some(address), _) => format!("http://{address}"),
            (_, Some(address)) => format!("socks5h://{address}"),
            _ => anyhow::bail!(message!(refresh_proxy_unavailable)),
        };
        client = client.proxy(crate::engine::authenticated_proxy(
            &endpoint,
            settings.proxy_auth.as_ref(),
        )?);
    }
    let client = client
        .build()
        .context(message!(create_subscription_client))?;
    let model = settings
        .device_model
        .as_deref()
        .unwrap_or(&settings.instance_name);
    let send = |client: &Client| -> Result<_> {
        Ok(crate::subscription_hwid::device_request(client, url.clone(), hwid, model)?.send())
    };
    let result = send(&client)?;
    #[cfg(target_os = "linux")]
    if route.is_none()
        && url.scheme() == "https"
        && let Err(err) = &result
        && err.is_connect()
        && err.is_timeout()
        && err.url().is_some_and(|failed| failed == &url)
        && let Ok(retry) = transport::retry(builder(), &url)
        && let Ok(client) = retry.build()
    {
        return send(&client)?.map_err(|_| anyhow::anyhow!(message!(download_subscription)));
    }
    result.map_err(|_| anyhow::anyhow!(message!(download_subscription)))
}

const DEFAULT_AGENT: &str = "Clash.Meta/1.19 Proxywatch/0.1";

pub fn validate_sources(settings: &Settings) -> Result<()> {
    settings.subscription_hwid.validate()?;
    if let Some(raw) = &settings.resolve_doh {
        doh::endpoint(raw)?;
    }
    ensure!(
        settings.fallback_subscription_urls.len() <= 8,
        message!(too_many_sources)
    );
    ensure!(
        !settings.subscription_url.is_empty()
            || (!settings.manual_links.is_empty()
                && settings.fallback_subscription_urls.is_empty()),
        message!(invalid_subscription_url)
    );
    let mut sources = HashSet::new();
    for address in addresses(settings) {
        let url = subscription_url(address, settings.subscription_hwid.enabled())?;
        ensure!(sources.insert(url), message!(duplicate_source));
    }
    if let Some(agent) = &settings.subscription_user_agent {
        ensure!(
            !agent.trim().is_empty()
                && agent.len() <= 512
                && agent.bytes().all(|c| c.is_ascii_graphic() || c == b' '),
            message!(invalid_agent)
        );
    }
    let mut manual = manual_nodes(settings)?;
    crate::single::fragment::validate_manual(settings, &manual)?;
    if settings.subscription_url.is_empty() {
        settings.filter_nodes(&mut manual)?;
    }
    Ok(())
}

fn addresses(settings: &Settings) -> impl Iterator<Item = &String> {
    std::iter::once(&settings.subscription_url)
        .filter(|s| !s.is_empty())
        .chain(&settings.fallback_subscription_urls)
}

pub(crate) fn manual_nodes(settings: &Settings) -> Result<Vec<Node>> {
    ensure!(
        settings.manual_links.len() <= 512,
        message!(subscription_node_limit)
    );
    ensure!(
        settings.manual_links.iter().map(String::len).sum::<usize>() <= MAX_BYTES,
        message!(subscription_size)
    );
    let mut names = HashSet::new();
    settings
        .manual_links
        .iter()
        .map(|line| {
            let node = if let Some(raw) = line.trim().strip_prefix(device::PREFIX) {
                device::parse(raw)?
            } else {
                formats::link_node(line.trim())
                    .map_err(|_| anyhow::anyhow!(message!(invalid_share_link)))?
            };
            ensure!(names.insert(node.name.clone()), message!(duplicate_node));
            Ok(node)
        })
        .collect()
}

pub fn load(settings: &Settings) -> Result<Subscription> {
    load_via(settings, None)
}

pub fn load_for_menu(paths: &Paths, settings: &Settings) -> Result<Subscription> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    if settings.refresh_route == RefreshRoute::Direct || settings.subscription_url.is_empty() {
        return load(settings);
    }
    let Some((address, [http, socks, mixed])) = crate::stop::bound_ports(paths) else {
        return load(settings);
    };
    let address = match address {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let endpoint = |port| SocketAddr::new(address, port);
    let route = Route {
        http: http.map(endpoint),
        socks: socks.map(endpoint),
        mixed: mixed.map(endpoint),
    };
    // Only send the saved proxy credentials to the live daemon, never a draft password.
    let mut draft = settings.clone();
    draft.proxy_auth = paths.load_settings()?.proxy_auth;
    load_via(&draft, Some(route))
}

pub fn load_via(settings: &Settings, route: Option<Route>) -> Result<Subscription> {
    let manual = manual_nodes(settings)?;
    if settings.subscription_url.is_empty() {
        ensure!(!manual.is_empty(), message!(invalid_subscription_url));
        return Ok(Subscription::from_manual(manual));
    }
    let route = match settings.refresh_route {
        RefreshRoute::Direct => None,
        RefreshRoute::Proxy if route.is_none() => {
            anyhow::bail!(message!(refresh_proxy_unavailable))
        }
        _ => route,
    };
    let mut primary = None;
    for address in addresses(settings) {
        let mut result = from_source(address, settings, route);
        if route.is_some()
            && settings.refresh_route == RefreshRoute::Auto
            && match &result {
                Ok(data) => data.nodes.is_empty(),
                Err(error) => !error.is::<PanelNotices>(),
            }
        {
            result = from_source(address, settings, None);
        }
        match result {
            Ok(mut data) if !data.nodes.is_empty() => {
                ensure!(
                    data.nodes.len() + manual.len() <= 512,
                    message!(subscription_node_limit)
                );
                // Warnings share the source index of an accepted profile.
                let offset = data.nodes.len()
                    + data
                        .skipped
                        .iter()
                        .filter(|item| !matches!(item, SkippedNode::Warning { .. }))
                        .count();
                for (i, node) in manual.into_iter().enumerate() {
                    ensure!(
                        !data.nodes.iter().any(|old| old.name == node.name),
                        message!(duplicate_node)
                    );
                    data.push_node(node, offset + i + 1);
                }
                return Ok(data);
            }
            result if primary.is_none() => primary = Some(result),
            _ => (),
        }
    }
    // Keep the primary diagnostic when no mirror has usable nodes.
    primary.context(message!(download_subscription))?
}

fn from_source(address: &str, settings: &Settings, route: Option<Route>) -> Result<Subscription> {
    let response = fetch(address, settings, route)?;
    let metadata = Metadata::read(response.headers());
    let rejected = metadata.as_ref().is_some_and(Metadata::rejected);
    let status = response.status();
    ensure!(
        status.is_success() || rejected,
        message!(subscription_status, status.as_u16())
    );
    match parse_response(response, settings) {
        Err(error) if error.is::<PanelNotices>() => {
            let mut panel = error.downcast::<PanelNotices>()?;
            panel.1 = metadata;
            Err(panel.into())
        }
        parsed if rejected => {
            // Keep the refusal reason, never the nodes from a rejected response.
            let mut messages = parsed
                .map(|mut data| data.take_notices())
                .unwrap_or_default();
            if messages.is_empty()
                && let Some(text) = metadata.as_ref().and_then(|m| m.announce.clone())
            {
                messages.push(text);
            }
            Err(PanelNotices(messages, metadata).into())
        }
        parsed => {
            let mut data = parsed?;
            data.metadata = metadata;
            Ok(data)
        }
    }
}

fn parse_response(response: Download, settings: &Settings) -> Result<Subscription> {
    ensure!(
        response.content_length().unwrap_or(0) <= MAX_BYTES as u64,
        message!(subscription_size)
    );
    let mut body = Vec::new();
    response
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| anyhow::anyhow!(message!(read_subscription)))?;
    formats::parse_body(&body, settings.subscription_format)
}

pub fn parse(bytes: &[u8]) -> Result<Subscription> {
    #[derive(Deserialize)]
    struct Document {
        proxies: Vec<Value>,
    }
    ensure!(bytes.len() <= MAX_BYTES, message!(subscription_size));
    let document: Document = serde_yaml_ng::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!(message!(subscription_format)))?;
    ensure!(
        document.proxies.len() <= 512,
        message!(subscription_node_limit)
    );
    parse_proxies(document.proxies.into_iter().map(Ok))
}

fn parse_proxies(entries: impl Iterator<Item = NodeResult<Value>>) -> Result<Subscription> {
    let mut result = Subscription {
        metadata: None,
        nodes: Vec::new(),
        skipped: Vec::new(),
    };
    let mut names = HashSet::new();
    let mut has_panel_entries = false;
    for (index, entry) in entries.enumerate() {
        ensure!(index < 512, message!(subscription_node_limit));
        let value = match entry {
            Ok(value) => value,
            Err(reason) => {
                result.skipped.push(SkippedNode::Entry {
                    index: index + 1,
                    reason,
                });
                continue;
            }
        };
        if value["server"] == "0.0.0.0" && port(&value) == Some(1) {
            has_panel_entries = true;
            let entry = match value["name"].as_str() {
                Some(name) if valid_node_name(name) && !name.contains("://") => {
                    SkippedNode::Notice {
                        index: index + 1,
                        text: name.trim().to_owned(),
                    }
                }
                _ => SkippedNode::Entry {
                    index: index + 1,
                    reason: node_error!(invalid_node_name),
                },
            };
            result.skipped.push(entry);
            continue;
        }
        let parsed = convert(&value).and_then(|node| {
            require!(names.insert(node.name.clone()), duplicate_node);
            Ok(node)
        });
        match parsed {
            Ok(node) => {
                result
                    .skipped
                    .extend(
                        warnings(&value)
                            .into_iter()
                            .map(|warning| SkippedNode::Warning {
                                index: index + 1,
                                warning,
                            }),
                    );
                result.push_node(node, index + 1);
            }
            Err(reason) => result.skipped.push(SkippedNode::Entry {
                index: index + 1,
                reason,
            }),
        }
    }
    if has_panel_entries && result.nodes.is_empty() {
        let notices = result.take_notices();
        ensure!(!notices.is_empty(), message!(invalid_node_name));
        return Err(PanelNotices(notices, None).into());
    }
    Ok(result)
}

pub fn valid_node_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= 150
        && !name.chars().any(|character| {
            character.is_control()
                || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn port(value: &Value) -> Option<u64> {
    value["port"]
        .as_u64()
        .or_else(|| value["port"].as_str()?.parse().ok())
}

fn convert(value: &Value) -> NodeResult<Node> {
    let fields = value
        .as_object()
        .ok_or_else(|| node_error!(invalid_entry))?;
    let name = text(fields, "name")?;
    require!(
        valid_node_name(name) && !name.contains("://"),
        invalid_node_name
    );
    if value["type"] == "wireguard" {
        validate_fields(fields)?;
        return wireguard::node(value, name);
    }
    let server = text(fields, "server")?;
    let port = port(value).ok_or_else(|| node_error!(invalid_node_port))?;
    validate_fields(fields)?;
    let protocol = text(fields, "type")?;
    let outbound = match protocol {
        "http" | "socks5" => {
            // Reject unsupported transport and authentication options instead of
            // silently downgrading a TLS proxy or dropping custom auth headers.
            require!(
                fields.keys().all(|key| matches!(
                    key.as_str(),
                    "name" | "type" | "server" | "port" | "username" | "password" | "udp" | "tls"
                ) || mihomo_fields::DISABLED_ONLY.contains(&key.as_str()))
                    && fields.get("tls").is_none_or(|v| v == false),
                plain_proxy_options
            );
            let mut endpoint = json!({"address":server, "port":port});
            if fields.contains_key("username") || fields.contains_key("password") {
                endpoint["users"] =
                    json!([{"user":text(fields,"username")?,"pass":text(fields,"password")?}]);
            }
            let kind = if protocol == "socks5" {
                "socks"
            } else {
                "http"
            };
            json!({"protocol":kind,"settings":{"servers":[endpoint]}})
        }
        "hysteria2" | "hy2" => hysteria(fields, server, port)?,
        "ss" => {
            let method = text(fields, "cipher")?;
            let password = text(fields, "password")?;
            json!({"protocol":"shadowsocks","settings":{"servers":[{"address":server,"port":port,"method":method,"password":password}]}})
        }
        "trojan" | "vmess" | "vless" => {
            let stream = stream_settings(fields, server, protocol)?;
            let mut endpoint = json!({"address":server,"port":port});
            let settings = if protocol == "trojan" {
                endpoint["password"] = json!(text(fields, "password")?);
                json!({"servers":[endpoint]})
            } else {
                let mut user = json!({"id":text(fields,"uuid")?});
                if protocol == "vless" {
                    let encryption = option(fields, "encryption")?
                        .filter(|s| !s.is_empty())
                        .unwrap_or("none");
                    user["encryption"] = json!(encryption);
                    copy_fields(fields, &mut user, &[("flow", "flow")]);
                } else {
                    user["security"] = json!(option(fields, "cipher")?.unwrap_or("auto"));
                    copy_fields(fields, &mut user, &[("alterId", "alterId")]);
                }
                endpoint["users"] = json!([user]);
                json!({"vnext":[endpoint]})
            };
            json!({"protocol":protocol,"settings":settings,"streamSettings":stream})
        }
        _ => return Err(node_error!(unsupported_proxy_type)),
    };
    validate_outbound(&outbound)?;
    Ok(Node {
        name: name.to_owned(),
        outbound,
    })
}

fn text<'a>(fields: &'a Map<String, Value>, key: &'static str) -> NodeResult<&'a str> {
    option(fields, key)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| node_error!(required_string, key))
}

fn option<'a>(fields: &'a Map<String, Value>, key: &'static str) -> NodeResult<Option<&'a str>> {
    fields
        .get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| node_error!(required_string, key))
        })
        .transpose()
}

fn warnings(value: &Value) -> Vec<NodeError> {
    use mihomo_fields::*;
    let Some(fields) = value.as_object() else {
        return Vec::new();
    };
    let protocol = value["type"].as_str().unwrap_or_default();
    let allowed: &[&str] = match protocol {
        "http" | "socks5" => &["username", "password"],
        "vless" => &["uuid", "flow", "encryption"],
        "vmess" => &["uuid", "cipher", "alterId"],
        "trojan" => &["password"],
        "ss" => &["cipher", "password", "udp-over-tcp"],
        "wireguard" => wireguard::OPTIONS,
        "hy2" | "hysteria2" => HYSTERIA2,
        _ => &[],
    };
    if fields.keys().any(|key| {
        let key = key.as_str();
        !(COMMON.contains(&key)
            || DISABLED_ONLY.contains(&key)
            || allowed.contains(&key)
            || protocol != "ss" && TLS.contains(&key)
            || matches!(protocol, "vless" | "vmess" | "trojan") && TRANSPORT.contains(&key))
    }) {
        // Unknown keys can themselves contain secrets.
        vec![node_error!(ignored_options)]
    } else {
        Vec::new()
    }
}

fn validate_fields(fields: &Map<String, Value>) -> NodeResult<()> {
    for &key in mihomo_fields::DISABLED_ONLY {
        require!(
            fields.get(key) != Some(&Value::Bool(true)),
            certificate_check_disabled,
            key
        );
        require!(
            fields.get(key).is_none_or(|value| value == false),
            unsupported_option,
            key
        );
    }
    for &key in mihomo_fields::BLOCKED {
        if key == "private-key" && fields.get("type").is_some_and(|v| v == "wireguard") {
            continue;
        }
        require!(!fields.contains_key(key), unsupported_option, key);
    }
    if let Some(smux) = fields.get("smux") {
        require!(
            smux.is_object() && smux["enabled"] == false,
            unsupported_smux
        );
    }
    Ok(())
}

fn copy_fields(fields: &Map<String, Value>, target: &mut Value, mapping: &[(&str, &str)]) {
    for &(from, to) in mapping {
        if let Some(value) = fields.get(from) {
            target[to] = value.clone();
        }
    }
}

fn tls_settings(fields: &Map<String, Value>, server: &str, quic: bool) -> NodeResult<Value> {
    let name = option(fields, "servername")?
        .or(option(fields, "sni")?)
        .filter(|s| !s.is_empty())
        .unwrap_or(server);
    let mut tls = json!({"serverName":name});
    copy_fields(
        fields,
        &mut tls,
        &[
            ("alpn", "alpn"),
            ("fingerprint", "pinnedPeerCertSha256"),
            ("name-cert-verify", "verifyPeerCertByName"),
            ("verify-peer-cert-by-name", "verifyPeerCertByName"),
            ("ech-config-list", "echConfigList"),
        ],
    );
    if !quic {
        copy_fields(fields, &mut tls, &[("client-fingerprint", "fingerprint")]);
    }
    Ok(tls)
}

fn stream_settings(fields: &Map<String, Value>, server: &str, protocol: &str) -> NodeResult<Value> {
    let network = option(fields, "network")?.unwrap_or("tcp");
    let mut stream = json!({"network":network});
    match network {
        "tcp" | "raw" => stream["network"] = json!("raw"),
        "http" => {
            stream["network"] = json!("raw");
            let mut request = json!({});
            if let Some(opts) = fields.get("http-opts") {
                copy_fields(
                    opts.as_object()
                        .ok_or_else(|| node_error!(unsupported_transport))?,
                    &mut request,
                    &[
                        ("path", "path"),
                        ("method", "method"),
                        ("headers", "headers"),
                    ],
                );
            }
            stream["tcpSettings"] = json!({"header":{"type":"http","request":request}});
        }
        "ws" | "httpupgrade" => {
            let mut ws = json!({});
            let mut upgrade = network == "httpupgrade";
            if let Some(value) = fields
                .get("http-upgrade-opts")
                .or_else(|| fields.get("ws-opts"))
            {
                let opts = value
                    .as_object()
                    .ok_or_else(|| node_error!(unsupported_transport))?;
                upgrade |= value["v2ray-http-upgrade"] == true;
                copy_fields(opts, &mut ws, &[("path", "path"), ("host", "host")]);
                if let Some(headers) = opts.get("headers") {
                    for (key, value) in headers
                        .as_object()
                        .ok_or_else(|| node_error!(unsupported_transport))?
                    {
                        if key.eq_ignore_ascii_case("host") {
                            ws["host"] = value.clone();
                        } else {
                            ws["headers"][key] = value.clone();
                        }
                    }
                }
                if let Some(ed) = opts.get("max-early-data") {
                    let n = ed
                        .as_u64()
                        .filter(|&n| n <= u32::MAX as u64)
                        .ok_or_else(|| node_error!(unsupported_transport))?;
                    if n > 0 {
                        require!(
                            option(opts, "early-data-header-name")?
                                .is_none_or(|s| s.eq_ignore_ascii_case("Sec-WebSocket-Protocol")),
                            unsupported_transport
                        );
                        let path = option(opts, "path")?.unwrap_or("/");
                        let sep = if path.contains('?') { '&' } else { '?' };
                        ws["path"] = json!(format!("{path}{sep}ed={n}"));
                    }
                }
            }
            if upgrade {
                stream["network"] = json!("httpupgrade");
                stream["httpupgradeSettings"] = ws;
            } else {
                stream["wsSettings"] = ws;
            }
        }
        "grpc" => {
            let mut grpc = json!({});
            if let Some(value) = fields.get("grpc-opts") {
                let opts = value
                    .as_object()
                    .ok_or_else(|| node_error!(unsupported_transport))?;
                copy_fields(
                    opts,
                    &mut grpc,
                    &[
                        ("grpc-service-name", "serviceName"),
                        ("authority", "authority"),
                    ],
                );
                if let Some(mode) = option(opts, "mode")? {
                    require!(matches!(mode, "gun" | "multi"), unsupported_transport);
                    grpc["multiMode"] = json!(mode == "multi");
                }
            }
            stream["grpcSettings"] = grpc;
        }
        "xhttp" => {
            if let Some(opts) = fields.get("xhttp-opts") {
                stream["xhttpSettings"] = xhttp(opts)?;
                if let Some(download) = opts.get("download-settings") {
                    require!(opts["mode"] != "stream-one", unsupported_transport);
                    stream["xhttpSettings"]["extra"]["downloadSettings"] =
                        download_settings(fields, opts, download, protocol)?;
                }
            }
        }
        _ => return Err(node_error!(unsupported_transport)),
    }
    apply_security(fields, server, protocol, &mut stream)?;
    Ok(stream)
}

fn apply_security(
    fields: &Map<String, Value>,
    server: &str,
    protocol: &str,
    stream: &mut Value,
) -> NodeResult<()> {
    let tls = match fields.get("tls") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| node_error!(secure_transport))?,
        None => protocol == "trojan" || fields.contains_key("reality-opts"),
    };
    if let Some(value) = fields.get("reality-opts") {
        require!(tls, secure_transport);
        let opts = value
            .as_object()
            .ok_or_else(|| node_error!(require_reality_opts))?;
        require!(
            opts.keys()
                .all(|name| mihomo_fields::REALITY.contains(&name.as_str())),
            unsupported_reality_options
        );
        // Xray negotiates the hybrid group through its TLS fingerprint.
        require!(
            opts.get("support-x25519mlkem768")
                .is_none_or(Value::is_boolean),
            unsupported_reality_group
        );
        let mut reality = json!({"publicKey":text(opts,"public-key")?,"serverName":tls_settings(fields,server,false)?["serverName"]});
        copy_fields(
            opts,
            &mut reality,
            &[
                ("short-id", "shortId"),
                ("spider-x", "spiderX"),
                ("mldsa65-verify", "mldsa65Verify"),
            ],
        );
        copy_fields(
            fields,
            &mut reality,
            &[("client-fingerprint", "fingerprint")],
        );
        stream["security"] = json!("reality");
        stream["realitySettings"] = reality;
    } else if tls {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = tls_settings(fields, server, false)?;
    } else {
        stream["security"] = json!("none");
    }
    Ok(())
}

fn download_settings(
    parent: &Map<String, Value>,
    options: &Value,
    download: &Value,
    protocol: &str,
) -> NodeResult<Value> {
    let overrides = download
        .as_object()
        .ok_or_else(|| node_error!(unsupported_transport))?;
    validate_fields(overrides)?;
    require!(
        overrides.keys().all(|key| {
            mihomo_fields::TLS.contains(&key.as_str())
                || mihomo_fields::DISABLED_ONLY.contains(&key.as_str())
                || matches!(
                    key.as_str(),
                    "server"
                        | "port"
                        | "path"
                        | "host"
                        | "headers"
                        | "reuse-settings"
                        | "reality-opts"
                )
        }),
        unsupported_transport
    );
    let mut fields = parent.clone();
    fields.extend(overrides.clone());
    let address = text(&fields, "server")?;
    let mut transport = json!({});
    for key in ["path", "host", "headers", "reuse-settings"] {
        if let Some(value) = download.get(key).or_else(|| options.get(key)) {
            transport[key] = value.clone();
        }
    }
    let mut stream =
        json!({"network":"xhttp","address":address,"xhttpSettings":xhttp(&transport)?});
    if let Some(port) = fields.get("port") {
        let port = port
            .as_u64()
            .or_else(|| port.as_str()?.parse().ok())
            .ok_or_else(|| node_error!(invalid_node_port))?;
        stream["port"] = json!(port);
    }
    apply_security(&fields, address, protocol, &mut stream)?;
    Ok(stream)
}

fn xhttp(value: &Value) -> NodeResult<Value> {
    let opts = value
        .as_object()
        .ok_or_else(|| node_error!(unsupported_transport))?;
    let mut xhttp = json!({});
    copy_fields(
        opts,
        &mut xhttp,
        &[
            ("host", "host"),
            ("path", "path"),
            ("mode", "mode"),
            ("extra", "extra"),
        ],
    );
    let mut extra = opts.get("extra").cloned().unwrap_or(json!({}));
    require!(extra.is_object(), unsupported_transport);
    copy_fields(opts, &mut extra, mihomo_fields::XHTTP_EXTRA);
    if let Some(reuse) = opts.get("reuse-settings") {
        let reuse = reuse
            .as_object()
            .ok_or_else(|| node_error!(unsupported_transport))?;
        extra["xmux"] = json!({});
        copy_fields(reuse, &mut extra["xmux"], mihomo_fields::XMUX);
    }
    if extra != json!({}) {
        xhttp["extra"] = extra;
    }
    Ok(xhttp)
}

fn hysteria(fields: &Map<String, Value>, server: &str, port: u64) -> NodeResult<Value> {
    let tls = tls_settings(fields, server, true)?;
    let mut stream = json!({
        "network":"hysteria","security":"tls","tlsSettings":tls,
        "hysteriaSettings":{"version":2,"auth":option(fields,"password")?.unwrap_or("")}
    });
    let mut masks = Vec::new();
    if let Some(value) = fields.get("obfs")
        && value != ""
    {
        require!(value == "salamander", unsupported_obfuscation);
        masks.push(
            json!({"type":"salamander","settings":{"password":text(fields,"obfs-password")?}}),
        );
    } else {
        require!(
            !fields.contains_key("obfs-password"),
            missing_obfuscation_type
        );
    }
    if let Some(ports) = fields.get("ports") {
        let ports = match ports {
            Value::String(ports) => ports.replace(':', "-"),
            Value::Number(n) => n.to_string(),
            _ => return Err(node_error!(invalid_node_port)),
        };
        let interval = match fields.get("hop-interval") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            None => "30".into(),
            _ => return Err(node_error!(invalid_hop_interval)),
        };
        masks.push(json!({"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","interval":interval,"remotePorts":ports}}));
    } else {
        require!(!fields.contains_key("hop-interval"), invalid_hop_interval);
    }
    if !masks.is_empty() {
        stream["finalmask"]["udp"] = json!(masks);
    }
    for (source, target) in [("up", "brutalUp"), ("down", "brutalDown")] {
        if let Some(value) = fields.get(source) {
            let speed = match value {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                _ => return Err(node_error!(invalid_hysteria_rate)),
            };
            let speed = speed.trim();
            let speed = if speed.parse::<f64>().is_ok() {
                format!("{speed} Mbps")
            } else {
                speed.to_owned()
            };
            stream["finalmask"]["quicParams"][target] = json!(speed);
            stream["finalmask"]["quicParams"]["congestion"] = json!("brutal");
        }
    }
    if let Some(profile) = fields.get("bbr-profile") {
        stream["finalmask"]["quicParams"]["bbrProfile"] = profile.clone();
    }
    Ok(
        json!({"protocol":"hysteria","settings":{"version":2,"address":server,"port":port},"streamSettings":stream}),
    )
}

#[cfg(test)]
#[path = "../tests/unit/subscription.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/subscription_sources.rs"]
mod source_tests;
