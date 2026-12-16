//! Normalize a single share URI into the same input as a Mihomo proxy entry.
use crate::runtime_text::{NodeResult, node_error, require};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{collections::HashMap, net::Ipv6Addr};

pub fn decode_base64(text: &str) -> Option<String> {
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|codec| codec.decode(text).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

pub(crate) fn decode(encoded: &str) -> NodeResult<String> {
    for escape in encoded.split('%').skip(1) {
        require!(
            escape
                .as_bytes()
                .get(..2)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)),
            invalid_share_link
        );
    }
    let value = percent_decode_str(encoded)
        .decode_utf8()
        .map_err(|_| node_error!(invalid_share_link))?;
    require!(!value.chars().any(char::is_control), invalid_share_link);
    Ok(value.into_owned())
}

#[derive(Default)]
struct Params(HashMap<String, String>);

impl Params {
    fn parse(query: &str) -> NodeResult<Self> {
        let mut params = Self::default();
        for part in query.split('&').filter(|part| !part.is_empty()) {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = decode(key)?;
            let value = decode(value)?;
            require!(params.0.insert(key, value).is_none(), invalid_share_link);
        }
        Ok(params)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn copy_to(&self, dst: &mut Value, pairs: &[(&str, &str)]) {
        if dst.is_null() {
            *dst = json!({});
        }
        for (key, field) in pairs {
            if let Some(value) = self.get(key) {
                dst[field] = json!(value);
            }
        }
    }

    fn check(&self) -> NodeResult<()> {
        for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
            if let Some(v) = self.get(key) {
                require!(
                    v == "0" || v.eq_ignore_ascii_case("false"),
                    unsupported_option,
                    key
                );
            }
        }
        for key in ["plugin", "fm"] {
            require!(self.get(key).is_none(), unsupported_option, key);
        }
        Ok(())
    }
}

fn port(text: &str) -> NodeResult<u16> {
    text.parse()
        .ok()
        .filter(|&v| v != 0)
        .ok_or_else(|| node_error!(invalid_node_port))
}

pub(crate) fn endpoint(value: &str, hy2: bool) -> NodeResult<(&str, u16, Option<&str>)> {
    let value = value.strip_suffix('/').unwrap_or(value);
    let (server, ports) = if let Some(ip) = value.strip_prefix('[') {
        let (host, rest) = ip
            .split_once(']')
            .ok_or_else(|| node_error!(invalid_server_name))?;
        require!(host.parse::<Ipv6Addr>().is_ok(), invalid_server_name);
        let ports = if rest.is_empty() {
            None
        } else {
            Some(
                rest.strip_prefix(':')
                    .ok_or_else(|| node_error!(invalid_node_port))?,
            )
        };
        (host, ports)
    } else {
        let (host, ports) = value
            .split_once(':')
            .map_or((value, None), |(host, p)| (host, Some(p)));
        require!(
            !host.is_empty() && !host.contains(['/', '@', '[', ']']),
            invalid_server_name
        );
        (host, ports)
    };
    let Some(ports) = ports else {
        require!(hy2, invalid_node_port);
        return Ok((server, 443, None));
    };
    if hy2 && ports.contains([',', '-']) {
        for range in ports.split(',') {
            let (start, end) = range.split_once('-').unwrap_or((range, range));
            require!(port(start)? <= port(end)?, invalid_node_port);
        }
        return Ok((
            server,
            port(ports.split([',', '-']).next().unwrap_or_default())?,
            Some(ports),
        ));
    }
    Ok((server, port(ports)?, None))
}

fn tls(node: &mut Value, options: &Params, protocol: &str) -> NodeResult<()> {
    let default = if matches!(protocol, "trojan" | "hysteria2") {
        "tls"
    } else {
        "none"
    };
    let security = options.get("security").unwrap_or(default);
    if protocol == "hysteria2" {
        require!(security == "tls", require_hysteria_tls);
    } else {
        node["tls"] = json!(security != "none");
    }
    match security {
        "none" => return Ok(()),
        "tls" => {
            options.copy_to(
                node,
                &[
                    ("pcs", "fingerprint"),
                    ("vcn", "verify-peer-cert-by-name"),
                    ("ech", "ech-config-list"),
                ],
            );
            if let Some(pin) = options.get("pinSHA256") {
                require!(
                    node.get("fingerprint").is_none(),
                    invalid_certificate_fingerprint
                );
                node["fingerprint"] = json!(pin);
            }
            if let Some(alpn) = options.get("alpn") {
                node["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
            }
        }
        "reality" => {
            let mut reality = json!({});
            options.copy_to(
                &mut reality,
                &[
                    ("pbk", "public-key"),
                    ("sid", "short-id"),
                    ("spx", "spider-x"),
                    ("pqv", "mldsa65-verify"),
                ],
            );
            require!(reality.get("public-key").is_some(), invalid_public_key);
            node["reality-opts"] = reality;
            node["client-fingerprint"] = json!("chrome");
        }
        _ => return Err(node_error!(unsupported_option, "security")),
    }
    options.copy_to(node, &[("fp", "client-fingerprint")]);
    let name = if matches!(protocol, "trojan" | "hysteria2") {
        "sni"
    } else {
        "servername"
    };
    node[name] = options
        .get("sni")
        .or_else(|| options.get("peer"))
        .map_or_else(|| node["server"].clone(), Value::from);
    Ok(())
}

fn transport(node: &mut Value, options: &Params) -> NodeResult<()> {
    let network = match options.get("type").unwrap_or("tcp") {
        "raw" | "tcp" => match options.get("headerType").unwrap_or("none") {
            "http" => "http",
            "none" => "tcp",
            _ => return Err(node_error!(unsupported_option, "headerType")),
        },
        "splithttp" => "xhttp",
        network @ ("ws" | "grpc" | "httpupgrade" | "xhttp") => network,
        _ => return Err(node_error!(unsupported_option, "network")),
    };
    node["network"] = json!(network);
    match network {
        "http" => {
            if let Some(host) = options.get("host") {
                node["http-opts"]["headers"]["Host"] = json!(host.split(',').collect::<Vec<_>>());
            }
            if let Some(path) = options.get("path") {
                node["http-opts"]["path"] = json!(path.split(',').collect::<Vec<_>>());
            }
        }
        "ws" => {
            options.copy_to(&mut node["ws-opts"], &[("path", "path")]);
            if let Some(host) = options.get("host") {
                node["ws-opts"]["headers"]["Host"] = json!(host);
            }
        }
        "httpupgrade" => options.copy_to(
            &mut node["http-upgrade-opts"],
            &[("host", "host"), ("path", "path")],
        ),
        "grpc" => options.copy_to(
            &mut node["grpc-opts"],
            &[
                ("serviceName", "grpc-service-name"),
                ("authority", "authority"),
                ("mode", "mode"),
            ],
        ),
        "xhttp" => {
            options.copy_to(
                &mut node["xhttp-opts"],
                &[("host", "host"), ("path", "path"), ("mode", "mode")],
            );
            if let Some(text) = options.get("extra") {
                let extra: Value =
                    serde_json::from_str(text).map_err(|_| node_error!(invalid_share_link))?;
                require!(extra.is_object(), invalid_share_link);
                node["xhttp-opts"]["extra"] = extra;
            }
        }
        _ => {}
    }
    Ok(())
}

fn vmess(node: &mut Value, options: &Params) -> NodeResult<()> {
    for key in ["aid", "alterId"] {
        require!(
            options.get(key).is_none_or(|value| value == "0"),
            vmess_aead_only
        );
    }
    node["cipher"] = json!(
        options
            .get("scy")
            .or_else(|| options.get("encryption"))
            .unwrap_or("auto")
    );
    Ok(())
}

fn legacy_vmess(data: &str, remark: &str) -> NodeResult<Value> {
    let text = decode_base64(data).ok_or_else(|| node_error!(invalid_share_link))?;
    let profile: Value =
        serde_json::from_str(&text).map_err(|_| node_error!(invalid_share_link))?;
    let mut params = Params::default();
    for (key, value) in profile
        .as_object()
        .ok_or_else(|| node_error!(invalid_share_link))?
    {
        match value {
            Value::String(text) => {
                params.0.insert(key.clone(), text.clone());
            }
            Value::Number(_) | Value::Bool(_) => {
                params.0.insert(key.clone(), value.to_string());
            }
            _ => require!(
                !matches!(
                    key.as_str(),
                    "aid" | "alterId" | "tls" | "port" | "net" | "insecure" | "allowInsecure"
                ),
                invalid_share_link
            ),
        }
    }
    params.check()?;
    let server = params
        .get("add")
        .ok_or_else(|| node_error!(missing_node_address))?;
    let server = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    let port = port(params.get("port").unwrap_or(""))?;
    let name = if remark.is_empty() {
        params.get("ps").unwrap_or(server)
    } else {
        remark
    };
    let mut node =
        json!({"type":"vmess","server":server,"port":port,"name":name,"uuid":profile["id"]});
    vmess(&mut node, &params)?;
    if let Some(value) = params.0.remove("type") {
        params.0.insert("headerType".into(), value);
    }
    if let Some(value) = params.0.remove("net") {
        if value == "grpc" {
            params.0.insert(
                "serviceName".into(),
                params.get("path").unwrap_or_default().to_owned(),
            );
            if let Some(mode @ ("gun" | "multi")) = params.get("headerType") {
                params.0.insert("mode".into(), mode.to_owned());
            }
        }
        params.0.insert("type".into(), value);
    }
    if let Some(value) = params.0.remove("tls") {
        params.0.insert("security".into(), value);
    }
    tls(&mut node, &params, "vmess")?;
    transport(&mut node, &params)?;
    Ok(node)
}

fn proxy_link(protocol: &str, link: &str, remark: &str) -> NodeResult<Value> {
    use ring::digest::{SHA256, digest};
    // An ordinary HTTP URL with a path or query is not a proxy endpoint.
    let authority = link.strip_suffix('/').unwrap_or(link);
    require!(
        !authority.contains(['/', '?', '\\']) && !authority.chars().any(char::is_whitespace),
        invalid_share_link
    );
    let (auth, address) = match authority.split_once('@') {
        Some((auth, address)) => (Some(auth), address),
        None => (None, authority),
    };
    require!(
        address
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.bytes().all(|c| c.is_ascii_digit())),
        invalid_node_port
    );
    let (server, port, _) = endpoint(address, false)?;
    let mut node = json!({"type":protocol,"server":server,"port":port,"name":remark});
    if remark.is_empty() {
        // Unlike a server address or credentials, this stable label can be displayed.
        let key = format!("{}:{port}", server.to_ascii_lowercase());
        let hash = digest(&SHA256, key.as_bytes());
        let suffix = u64::from_be_bytes(hash.as_ref()[..8].try_into().unwrap());
        node["name"] = json!(format!("{}-{suffix:016x}", protocol.to_ascii_uppercase()));
    }
    if let Some(auth) = auth {
        // Decode after splitting to keep encoded delimiters inside the correct field.
        let (username, password) = auth
            .split_once(':')
            .ok_or_else(|| node_error!(invalid_share_link))?;
        require!(
            !username.is_empty() && !password.is_empty(),
            invalid_share_link
        );
        node["username"] = json!(decode(username)?);
        node["password"] = json!(decode(password)?);
    }
    Ok(node)
}

fn wireguard(link: &str, remark: &str, options: Params) -> Option<Value> {
    let name = if remark.is_empty() {
        "WireGuard"
    } else {
        remark
    };
    let Some((secret, host)) = link.rsplit_once('@') else {
        if !options.0.is_empty() {
            return None;
        }
        let text = zeroize::Zeroizing::new(decode_base64(link)?);
        return crate::subscription::wireguard::profile(&text, name);
    };
    let (server, port, _) = endpoint(host, false).ok()?;
    let mut node = json!({"type":"wireguard","name":name,"server":server,"port":port,"private-key":decode(secret).ok()?});
    for (k, v) in options.0 {
        let field = match k.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "address" | "localaddress" => "address",
            "publickey" => "public-key",
            "presharedkey" | "psk" => "pre-shared-key",
            "reserved" => "reserved",
            "allowedips" => "allowed-ips",
            "persistentkeepalive" | "keepalive" => "persistent-keepalive",
            "mtu" => "mtu",
            _ => return None,
        };
        if node.get(field).is_some() {
            return None;
        }
        node[field] = if matches!(field, "mtu" | "persistent-keepalive") {
            json!(v.parse::<u16>().ok()?)
        } else {
            json!(v)
        };
    }
    Some(node)
}

pub fn parse(line: &str) -> NodeResult<Value> {
    let (scheme, link) = line
        .trim()
        .split_once("://")
        .ok_or_else(|| node_error!(invalid_share_link))?;
    let scheme = scheme.to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "wg" | "wireguard" => "wireguard",
        "hy2" => "hysteria2",
        p @ ("hysteria2" | "ss" | "trojan" | "vmess" | "vless" | "http" | "socks5") => p,
        _ => return Err(node_error!(unsupported_proxy_type)),
    };
    let (link, fragment) = link.split_once('#').unwrap_or((link, ""));
    let remark = decode(fragment.split('?').next().unwrap_or_default())?;
    if matches!(protocol, "http" | "socks5") {
        return proxy_link(protocol, link, &remark);
    }
    let (link, query) = link.split_once('?').unwrap_or((link, ""));
    let options = Params::parse(query)?;
    options.check()?;
    if protocol == "wireguard" {
        return wireguard(link, &remark, options).ok_or_else(|| node_error!(invalid_wireguard));
    }
    if protocol == "vmess" && !link.contains('@') {
        return legacy_vmess(&decode(link)?, &remark);
    }

    // Split the endpoint before decoding credentials: passwords may contain escaped @ or :.
    let hy2 = protocol == "hysteria2";
    let legacy;
    let (mut auth, address) = if let Some((user, host)) = link.rsplit_once('@') {
        (decode(user)?, host)
    } else if protocol == "ss" {
        legacy = decode_base64(&decode(link)?).ok_or_else(|| node_error!(invalid_share_link))?;
        let (user, host) = legacy
            .rsplit_once('@')
            .ok_or_else(|| node_error!(invalid_share_link))?;
        (user.to_owned(), host)
    } else {
        require!(hy2, invalid_share_link);
        (String::new(), link)
    };
    require!(hy2 || !auth.is_empty(), invalid_share_link);
    let (server, port, ports) = endpoint(address, hy2)?;
    let name = if remark.is_empty() { server } else { &remark };
    let mut node = json!({"name":name,"server":server,"port":port,"type":protocol});
    match protocol {
        "ss" => {
            if !auth.contains(':') {
                auth = decode_base64(&auth).ok_or_else(|| node_error!(invalid_share_link))?;
            }
            let (cipher, password) = auth
                .split_once(':')
                .ok_or_else(|| node_error!(invalid_share_link))?;
            require!(
                !cipher.is_empty() && !password.is_empty(),
                invalid_share_link
            );
            node["cipher"] = json!(cipher);
            node["password"] = json!(password);
            return Ok(node);
        }
        "hysteria2" => {
            node["password"] = json!(auth);
            if let Some(ports) = ports {
                node["ports"] = json!(ports);
            }
            options.copy_to(
                &mut node,
                &[
                    ("obfs", "obfs"),
                    ("obfs-password", "obfs-password"),
                    ("up", "up"),
                    ("down", "down"),
                    ("hop-interval", "hop-interval"),
                ],
            );
        }
        "trojan" => node["password"] = json!(auth),
        "vmess" => {
            node["uuid"] = json!(auth);
            vmess(&mut node, &options)?;
        }
        "vless" => {
            node["uuid"] = json!(auth);
            options.copy_to(&mut node, &[("flow", "flow"), ("encryption", "encryption")]);
        }
        _ => unreachable!(),
    }
    tls(&mut node, &options, protocol)?;
    if !hy2 {
        transport(&mut node, &options)?;
    }
    Ok(node)
}

#[cfg(test)]
#[path = "../tests/unit/share_link.rs"]
mod tests;
