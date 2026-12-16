use crate::runtime_text::{NodeResult, node_error, require};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Map, Value, json};
use std::net::IpAddr;

#[path = "../data/xray-transports.rs"]
mod transports;

// Inspect only normalized client settings. A certificate pin is independent
// of the TLS client fingerprint, and QUIC does not use this Xray option.
pub fn warnings(outbound: &Value) -> Vec<crate::runtime_text::NodeError> {
    let mut plain_proxy = false;
    let mut randomized = false;
    let mut missing = false;
    let mut inspect = |stream: &Value| {
        let fp = match stream["security"].as_str() {
            Some("tls") if stream["network"] != "hysteria" => {
                let fp = stream["tlsSettings"]["fingerprint"]
                    .as_str()
                    .unwrap_or_default();
                missing |= fp.is_empty();
                fp
            }
            Some("reality") => stream["realitySettings"]["fingerprint"]
                .as_str()
                .unwrap_or_default(),
            _ => return,
        };
        randomized |= fp.eq_ignore_ascii_case("randomized");
    };
    for hop in outbound
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(std::slice::from_ref(outbound))
    {
        plain_proxy |= matches!(hop["protocol"].as_str(), Some("socks" | "http"));
        let stream = &hop["streamSettings"];
        inspect(stream);
        let xhttp = &stream["xhttpSettings"];
        if let Some(download) = xhttp.get("extra").unwrap_or(xhttp).get("downloadSettings") {
            inspect(download);
        }
    }
    let mut warnings = Vec::new();
    if plain_proxy {
        warnings.push(node_error!(plain_proxy_warning));
    }
    if randomized {
        warnings.push(node_error!(randomized_fingerprint));
    }
    if missing {
        warnings.push(node_error!(missing_fingerprint));
    }
    warnings
}

pub fn validate_outbound(value: &Value) -> NodeResult<()> {
    let outbound = fields(value, &["protocol", "settings", "streamSettings"])?;
    let protocol = string(outbound, "protocol")?;
    let stream = &value["streamSettings"];
    let settings = &value["settings"];
    let (server, encrypted) = match protocol {
        "socks" | "http" => {
            require!(
                !outbound.contains_key("streamSettings"),
                plain_proxy_options
            );
            fields(settings, &["servers"])?;
            let server = single(&settings["servers"])?;
            let options = fields(server, &["address", "port", "users"])?;
            endpoint(server)?;
            if let Some(users) = options.get("users") {
                let account = fields(single(users)?, &["user", "pass"])?;
                let user = string(account, "user")?;
                let pass = string(account, "pass")?;
                // RFC 1929 uses one-octet lengths. HTTP Basic separates fields with a colon.
                require!(
                    if protocol == "socks" {
                        user.len() <= 255 && pass.len() <= 255
                    } else {
                        !user.contains(':')
                    },
                    invalid_proxy_credentials
                );
            }
            return Ok(());
        }
        "wireguard" => return crate::subscription::wireguard::validate(value),
        "hysteria" => return validate_hysteria(settings, stream),
        "vless" | "vmess" => {
            fields(settings, &["vnext"])?;
            let server = single(&settings["vnext"])?;
            fields(server, &["address", "port", "users"])?;
            let user = single(&server["users"])?;
            require!(
                user["id"]
                    .as_str()
                    .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
                invalid_uuid
            );
            if protocol == "vless" {
                let account = fields(user, &["id", "flow", "encryption"])?;
                let encryption = string(account, "encryption")?.trim();
                if let Some(flow) = optional(account, "flow")? {
                    require!(
                        matches!(flow, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"),
                        require_vision
                    );
                }
                (
                    server,
                    !encryption.is_empty() && !encryption.eq_ignore_ascii_case("none"),
                )
            } else {
                let account = fields(user, &["id", "alterId", "security"])?;
                require!(
                    account.get("alterId").is_none_or(|id| id == 0)
                        && matches!(
                            optional(account, "security")?.unwrap_or("auto"),
                            "auto" | "aes-128-gcm" | "chacha20-poly1305"
                        ),
                    unsupported_encryption
                );
                (server, true)
            }
        }
        "trojan" | "shadowsocks" => {
            fields(settings, &["servers"])?;
            let server = single(&settings["servers"])?;
            if protocol == "shadowsocks" {
                let options = fields(server, &["address", "port", "password", "method"])?;
                let method = string(options, "method")?;
                let password = string(options, "password")?;
                if !transports::AEAD.contains(&method) {
                    let length = match method {
                        "2022-blake3-aes-128-gcm" => 16,
                        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
                        _ => return Err(node_error!(unsupported_encryption)),
                    };
                    require!(
                        password
                            .split(':')
                            .all(|key| STANDARD.decode_slice(key, &mut [0; 32]) == Ok(length)),
                        invalid_ss_key
                    );
                }
            } else {
                string(
                    fields(server, &["address", "port", "password"])?,
                    "password",
                )?;
            }
            (server, protocol == "shadowsocks")
        }
        _ => return Err(node_error!(unsupported_outbound)),
    };
    endpoint(server)?;
    if stream.is_null() && encrypted {
        return Ok(());
    }
    validate_stream(
        stream,
        encrypted || private_address(&server["address"]),
        false,
    )
}

fn private_address(address: &Value) -> bool {
    match address.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
        Some(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Some(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        None => false,
    }
}

fn validate_stream(stream: &Value, allow_plain: bool, download: bool) -> NodeResult<()> {
    let options = stream
        .as_object()
        .ok_or_else(|| node_error!(expected_xray_object))?;
    let network = optional(options, "network")?.unwrap_or("raw");
    let transport = match network {
        "raw" | "tcp" if options.contains_key("rawSettings") => "rawSettings",
        "raw" | "tcp" => "tcpSettings",
        "ws" => "wsSettings",
        "httpupgrade" => "httpupgradeSettings",
        "grpc" => "grpcSettings",
        "xhttp" => "xhttpSettings",
        _ => return Err(node_error!(unsupported_transport)),
    };
    let security = match optional(options, "security")?.unwrap_or("none") {
        "none" | "" if allow_plain => "security",
        "tls" => {
            if let Some(tls) = options.get("tlsSettings") {
                validate_tls(tls)?;
            }
            "tlsSettings"
        }
        "reality" => {
            require!(
                matches!(network, "raw" | "tcp" | "grpc" | "xhttp"),
                unsupported_transport
            );
            validate_reality(&stream["realitySettings"])?;
            "realitySettings"
        }
        _ => return Err(node_error!(secure_transport)),
    };
    require!(
        options
            .keys()
            .all(
                |key| ["network", "security", transport, security].contains(&key.as_str())
                    || (download && matches!(key.as_str(), "address" | "port"))
            ),
        unexpected_xray_options
    );
    if download {
        require!(network == "xhttp", unsupported_transport);
        if let Some(address) = optional(options, "address")? {
            host(address)?;
        }
        if let Some(port) = options.get("port") {
            require!(
                port.as_u64().is_some_and(|n| (1..=65535).contains(&n)),
                invalid_node_port
            );
        }
    }
    let Some(config) = options.get(transport) else {
        return Ok(());
    };
    match network {
        "raw" | "tcp" => {
            let raw = fields(config, &["header"])?;
            if let Some(header) = raw.get("header") {
                let header = fields(header, &["type", "request"])?;
                require!(
                    matches!(string(header, "type")?, "http" | "none"),
                    unsupported_transport
                );
                if let Some(request) = header.get("request") {
                    let request = fields(request, &["method", "headers", "path", "version"])?;
                    require!(
                        optional(request, "method")?.is_none_or(http_token)
                            && optional(request, "version")?
                                .is_none_or(|s| matches!(s, "1.0" | "1.1")),
                        unexpected_xray_options
                    );
                    if let Some(paths) = request.get("path") {
                        let valid = |item: &Value| {
                            item.as_str().is_some_and(|s| {
                                s.starts_with('/')
                                    && !s.chars().any(|c| c.is_control() || c.is_whitespace())
                            })
                        };
                        require!(
                            valid(paths)
                                || paths.as_array().is_some_and(
                                    |items| !items.is_empty() && items.iter().all(valid)
                                ),
                            unexpected_xray_options
                        );
                    }
                    if let Some(headers) = request.get("headers") {
                        validate_headers(headers, true)?;
                    }
                }
            }
        }
        "ws" | "httpupgrade" => {
            let map = fields(config, &["path", "host", "headers", "heartbeatPeriod"])?;
            if let Some(headers) = map.get("headers") {
                validate_headers(headers, false)?;
            }
            for key in ["path", "host"] {
                optional(map, key)?;
            }
            require!(
                map.get("heartbeatPeriod").is_none_or(nonnegative_int),
                unexpected_xray_options
            );
        }
        "grpc" => {
            let map = fields(config, transports::GRPC)?;
            for key in ["serviceName", "authority", "user_agent"] {
                optional(map, key)?;
            }
            require!(
                ["multiMode", "permit_without_stream"]
                    .iter()
                    .all(|key| map.get(*key).is_none_or(Value::is_boolean))
                    && [
                        "idle_timeout",
                        "health_check_timeout",
                        "initial_windows_size"
                    ]
                    .iter()
                    .all(|key| map.get(*key).is_none_or(nonnegative_int)),
                unexpected_xray_options
            );
        }
        "xhttp" => {
            let map = fields(config, transports::XHTTP)?;
            require!(
                matches!(
                    optional(map, "mode")?.unwrap_or("auto"),
                    "" | "auto" | "packet-up" | "stream-up" | "stream-one"
                ),
                unsupported_transport
            );
            for key in ["path", "host"] {
                optional(map, key)?;
            }
            let params = if let Some(extra) = map.get("extra") {
                fields(config, &["path", "host", "mode", "extra"])?;
                let params = fields(extra, transports::XHTTP)?;
                require!(
                    ["extra", "path", "host", "mode"]
                        .iter()
                        .all(|key| !params.contains_key(*key)),
                    unexpected_xray_options
                );
                params
            } else {
                map
            };
            validate_xhttp_options(params, download)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn nonnegative_int(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| n <= i32::MAX as u64)
}

fn valid_range(value: &Value) -> bool {
    if let Some(range) = value.as_str() {
        let (low, high) = range.split_once('-').unwrap_or((range, range));
        return matches!((low.parse::<i32>(), high.parse::<i32>()),
            (Ok(low), Ok(high)) if low >= 0 && high >= low);
    }
    nonnegative_int(value)
}

fn validate_xhttp_options(options: &Map<String, Value>, download: bool) -> NodeResult<()> {
    for (key, value) in options {
        match key.as_str() {
            "headers" => validate_headers(value, false)?,
            "downloadSettings" => {
                require!(!download, unexpected_xray_options);
                validate_stream(value, false, true)?;
            }
            "xmux" => {
                for (name, param) in fields(value, transports::XMUX)? {
                    require!(
                        if name == "hKeepAlivePeriod" {
                            param.is_i64()
                        } else {
                            valid_range(param)
                        },
                        unexpected_xray_options
                    );
                }
            }
            "xPaddingBytes"
            | "sessionIDLength"
            | "uplinkChunkSize"
            | "scMaxEachPostBytes"
            | "scMinPostsIntervalMs"
            | "scStreamUpServerSecs" => {
                require!(valid_range(value), unexpected_xray_options);
            }
            "xPaddingObfsMode" | "noGRPCHeader" | "noSSEHeader" => {
                require!(value.is_boolean(), unexpected_xray_options);
            }
            "scMaxBufferedPosts" | "serverMaxHeaderBytes" => {
                require!(nonnegative_int(value), unexpected_xray_options);
            }
            _ => {
                require!(
                    value
                        .as_str()
                        .is_some_and(|s| !s.chars().any(char::is_control)),
                    unexpected_xray_options
                );
            }
        }
    }
    Ok(())
}

fn http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

fn validate_headers(headers: &Value, lists: bool) -> NodeResult<()> {
    let valid = |value: &Value| {
        value
            .as_str()
            .is_some_and(|s| !s.chars().any(char::is_control))
    };
    let headers = headers
        .as_object()
        .ok_or_else(|| node_error!(expected_xray_object))?;
    for (name, value) in headers {
        require!(
            http_token(name)
                && (valid(value)
                    || lists
                        && value
                            .as_array()
                            .is_some_and(|list| !list.is_empty() && list.iter().all(valid))),
            unexpected_xray_options
        );
    }
    Ok(())
}

fn validate_reality(value: &Value) -> NodeResult<()> {
    let reality = fields(
        value,
        &[
            "serverName",
            "publicKey",
            "password",
            "shortId",
            "fingerprint",
            "spiderX",
            "mldsa65Verify",
        ],
    )?;
    host(string(reality, "serverName")?)?;
    let key = match (
        optional(reality, "publicKey")?,
        optional(reality, "password")?,
    ) {
        (Some(key), None) | (None, Some(key)) => key,
        _ => return Err(node_error!(invalid_public_key)),
    };
    require!(valid_reality_key(key), invalid_public_key);
    if let Some(short_id) = optional(reality, "shortId")? {
        require!(
            short_id.len() <= 16
                && short_id.len().is_multiple_of(2)
                && short_id.bytes().all(|b| b.is_ascii_hexdigit()),
            invalid_short_id
        );
    }
    if let Some(path) = optional(reality, "spiderX")? {
        require!(
            path.is_empty()
                || (path.starts_with('/')
                    && !path.starts_with("//")
                    && path.split('%').skip(1).all(|part| part
                        .as_bytes()
                        .get(..2)
                        .is_some_and(|bytes| bytes.iter().all(u8::is_ascii_hexdigit)))),
            unsupported_reality_options
        );
    }
    if let Some(key) = optional(reality, "mldsa65Verify")? {
        require!(
            key.is_empty() || URL_SAFE_NO_PAD.decode_slice(key, &mut [0; 1952]) == Ok(1952),
            invalid_public_key
        );
    }
    if let Some(fp) = optional(reality, "fingerprint")? {
        validate_fingerprint(fp)?;
    }
    Ok(())
}

fn validate_tls(value: &Value) -> NodeResult<()> {
    let tls = fields(
        value,
        &[
            "serverName",
            "alpn",
            "fingerprint",
            "pinnedPeerCertSha256",
            "verifyPeerCertByName",
            "echConfigList",
        ],
    )?;
    if let Some(name) = optional(tls, "serverName")? {
        require!(!name.eq_ignore_ascii_case("fromMitm"), unsupported_tls_name);
        host(name)?;
    }
    if let Some(fp) = optional(tls, "fingerprint")? {
        validate_fingerprint(fp)?;
    }
    if let Some(alpn) = tls.get("alpn") {
        require!(
            alpn.as_array().is_some_and(|items| !items.is_empty()
                && items
                    .iter()
                    .all(|item| item.as_str().is_some_and(|s| !s.is_empty()
                        && s.len() <= 255
                        && !s.eq_ignore_ascii_case("fromMitm")
                        && !s.chars().any(char::is_control)))),
            invalid_alpn
        );
    }
    if let Some(pin) = optional(tls, "pinnedPeerCertSha256")? {
        for pin in pin.split(',') {
            let pin = pin.trim().replace(':', "");
            require!(
                pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
                invalid_certificate_fingerprint
            );
        }
    }
    if let Some(allowed) = optional(tls, "verifyPeerCertByName")? {
        for name in allowed.split(',') {
            require!(
                !name.trim().eq_ignore_ascii_case("fromMitm"),
                unsupported_tls_name
            );
            host(name.trim())?;
        }
    }
    // Xray treats URLs in this field as a request to fetch ECH from an external resolver.
    if let Some(ech) = optional(tls, "echConfigList")? {
        require!(STANDARD.decode(ech).is_ok(), unexpected_xray_options);
    }
    Ok(())
}

fn validate_hysteria(settings: &Value, stream: &Value) -> NodeResult<()> {
    fields(settings, &["version", "address", "port"])?;
    endpoint(settings)?;
    fields(
        stream,
        &[
            "network",
            "security",
            "tlsSettings",
            "hysteriaSettings",
            "finalmask",
        ],
    )?;
    require!(
        settings["version"] == 2 && stream["network"] == "hysteria" && stream["security"] == "tls",
        require_hysteria_tls
    );
    let transport = fields(&stream["hysteriaSettings"], &["version", "auth"])?;
    require!(
        transport.get("version").and_then(Value::as_u64) == Some(2),
        require_hysteria_transport
    );
    optional(transport, "auth")?;
    validate_tls(&stream["tlsSettings"])?;
    if let Some(value) = stream.get("finalmask") {
        validate_mask(value)?;
    }
    Ok(())
}

fn validate_mask(value: &Value) -> NodeResult<()> {
    let mask = fields(value, &["udp", "quicParams"])?;
    if let Some(udp) = mask.get("udp") {
        let masks = udp
            .as_array()
            .ok_or_else(|| node_error!(unsupported_udp_mask))?;
        require!((1..=2).contains(&masks.len()), unsupported_udp_mask);
        for (index, entry) in masks.iter().enumerate() {
            fields(entry, &["type", "settings"])?;
            let settings = &entry["settings"];
            match entry["type"].as_str() {
                Some("salamander") if index == 0 => {
                    let password = string(fields(settings, &["password"])?, "password")?;
                    require!(password.len() >= 4, unsupported_obfuscation);
                }
                Some("udphop") if index + 1 == masks.len() => {
                    let options = fields(settings, &["mode", "remotePorts", "interval"])?;
                    require!(
                        string(options, "mode")? == "intervalLocal,intervalRemote",
                        unsupported_udp_mask
                    );
                    validate_hop(settings)?;
                }
                _ => return Err(node_error!(unsupported_udp_mask)),
            }
        }
    }
    if let Some(value) = mask.get("quicParams") {
        let quic = fields(
            value,
            &["congestion", "brutalUp", "brutalDown", "bbrProfile"],
        )?;
        if let Some(congestion) = optional(quic, "congestion")? {
            require!(
                matches!(congestion, "brutal" | "reno" | "bbr"),
                unsupported_congestion
            );
        }
        if let Some(profile) = optional(quic, "bbrProfile")? {
            require!(
                matches!(profile, "standard" | "conservative" | "aggressive"),
                invalid_bbr
            );
        }
        for name in ["brutalUp", "brutalDown"] {
            if let Some(speed) = optional(quic, name)? {
                let speed = bandwidth(speed)?;
                require!(speed == 0.0 || speed >= 65536.0, brutal_minimum);
            }
        }
    }
    Ok(())
}

fn validate_hop(settings: &Value) -> NodeResult<()> {
    let ports = settings["remotePorts"]
        .as_str()
        .ok_or_else(|| node_error!(invalid_node_port))?;
    let mut total = 0;
    for range in ports.split(',') {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let parse = |port: &str| {
            port.parse::<u16>()
                .map_err(|_| node_error!(invalid_node_port))
        };
        let (start, end) = (parse(start)?, parse(end)?);
        require!(start > 0 && start <= end, invalid_node_port);
        total += u32::from(end - start) + 1;
        require!(total <= 65535, invalid_node_port);
    }
    let interval = &settings["interval"];
    let seconds = interval
        .as_i64()
        .or_else(|| interval.as_str()?.parse().ok());
    require!(
        seconds.is_some_and(|n| (5..=i32::MAX as i64).contains(&n)),
        invalid_hop_interval
    );
    Ok(())
}

// Xray moved hopping from QUIC parameters to the UDP mask list in 26.9.9.
// Keep one representation in the cache and convert only for the selected executable.
pub fn adapt_udp_hop(config: &mut Value, binary: &str) {
    let Some(mask) = config.pointer_mut("/outbounds/0/streamSettings/finalmask") else {
        return;
    };
    let Some(udp) = mask.get_mut("udp").and_then(Value::as_array_mut) else {
        return;
    };
    if udp.last().is_some_and(|entry| entry["type"] == "udphop")
        && crate::xray_binary::inspect_binary(binary)
            .is_some_and(|(_, version)| version < [26, 9, 9])
    {
        let hop = udp.pop().unwrap();
        let settings = &hop["settings"];
        mask["quicParams"]["udpHop"] =
            json!({"ports":settings["remotePorts"],"interval":settings["interval"]});
    }
}

fn fields<'a>(value: &'a Value, allowed: &[&str]) -> NodeResult<&'a Map<String, Value>> {
    let options = value
        .as_object()
        .ok_or_else(|| node_error!(expected_xray_object))?;
    require!(
        options.keys().all(|key| allowed.contains(&key.as_str())),
        unexpected_xray_options
    );
    Ok(options)
}

fn single(value: &Value) -> NodeResult<&Value> {
    match value.as_array().map(Vec::as_slice) {
        Some([item]) => Ok(item),
        _ => Err(node_error!(expected_one_item)),
    }
}

fn string<'a>(fields: &'a Map<String, Value>, key: &'static str) -> NodeResult<&'a str> {
    optional(fields, key)?
        .filter(|text| !text.is_empty())
        .ok_or_else(|| node_error!(missing_field, key))
}

fn optional<'a>(fields: &'a Map<String, Value>, key: &'static str) -> NodeResult<Option<&'a str>> {
    fields
        .get(key)
        .map(|value| {
            value
                .as_str()
                .filter(|s| !s.chars().any(char::is_control))
                .ok_or_else(|| node_error!(expected_string, key))
        })
        .transpose()
}

fn endpoint(value: &Value) -> NodeResult<()> {
    host(
        value["address"]
            .as_str()
            .ok_or_else(|| node_error!(missing_node_address))?,
    )?;
    require!(
        value["port"]
            .as_u64()
            .is_some_and(|port| (1..=65535).contains(&port)),
        invalid_node_port
    );
    Ok(())
}

pub(crate) fn host(value: &str) -> NodeResult<()> {
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let host = value.strip_suffix('.').unwrap_or(value);
    require!(
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            }),
        invalid_server_name
    );
    Ok(())
}

fn valid_reality_key(value: &str) -> bool {
    URL_SAFE_NO_PAD.decode_slice(value, &mut [0; 32]) == Ok(32)
}

fn bandwidth(value: &str) -> NodeResult<f64> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Ok(0.0);
    }
    let end = value
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(value.len());
    let number: f64 = value[..end]
        .parse()
        .map_err(|_| node_error!(invalid_quic_rate))?;
    let factor = match value[end..].trim() {
        "" | "b" | "bps" => 1.0,
        "k" | "kb" | "kbps" => 1024.0,
        "m" | "mb" | "mbps" => 1024.0 * 1024.0,
        "g" | "gb" | "gbps" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tbps" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return Err(node_error!(unknown_quic_unit)),
    };
    let speed = number * factor / 8.0;
    require!(
        speed.is_finite() && speed >= 0.0 && speed <= u64::MAX as f64,
        invalid_quic_rate
    );
    Ok(speed)
}

fn validate_fingerprint(value: &str) -> NodeResult<()> {
    // Xray's REALITY client uses the TLS registry except for unsafe and hellogolang.
    // An empty fingerprint selects Xray's default, independently of the named presets.
    const NAMES: &[&str] = &include!("../data/xray-v26.7.28-reality-fingerprints.ron");
    require!(
        value.is_empty() || NAMES.iter().any(|name| name.eq_ignore_ascii_case(value)),
        unknown_fingerprint
    );
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/profile.rs"]
mod tests;
