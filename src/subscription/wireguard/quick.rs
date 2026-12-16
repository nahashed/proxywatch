use super::*;
use crate::{
    runtime_text::message,
    storage::{Paths, Settings},
};
use anyhow::{Context, ensure};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::{fs::File, io::Read, os::unix::fs::OpenOptionsExt, path::Path};
use zeroize::Zeroizing;

const LIMIT: u64 = 256 * 1024;

pub(crate) fn import(paths: &Paths, path: &Path) -> anyhow::Result<()> {
    let error = message!(invalid_wireguard);
    let name = path.file_stem().and_then(|s| s.to_str()).context(error)?;
    ensure!(
        super::super::valid_node_name(name) && !name.contains("://"),
        error
    );
    let file = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .context(error)?;
    ensure!(file.metadata().context(error)?.is_file(), error);
    let mut body = Zeroizing::new(String::new());
    file.take(LIMIT + 1)
        .read_to_string(&mut body)
        .context(error)?;
    ensure!(body.len() as u64 <= LIMIT, error);

    // Keep only configuration data. Never retain commands, comments or the
    // path to a local file, and never run wg-quick or apply host DNS/routes.
    let mut clean = Zeroizing::new(String::new());
    for line in body.trim_start_matches('\u{feff}').lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, _)) = line.split_once('=')
            && matches!(
                key.trim().to_ascii_lowercase().as_str(),
                "dns"
                    | "listenport"
                    | "fwmark"
                    | "table"
                    | "preup"
                    | "postup"
                    | "predown"
                    | "postdown"
                    | "saveconfig"
            )
        {
            continue;
        }
        clean.push_str(line);
        clean.push('\n');
    }
    let link = format!(
        "wireguard://{}#{}",
        URL_SAFE_NO_PAD.encode(clean.as_bytes()),
        utf8_percent_encode(name, NON_ALPHANUMERIC)
    );
    super::super::formats::link_node(&link).map_err(|_| anyhow::anyhow!(error))?;
    paths.update_settings(|| {
        let mut settings = if paths.has_settings() {
            paths.load_settings()?
        } else {
            Settings::default()
        };
        settings.manual_links.push(link);
        Ok(settings)
    })
}

fn put(dst: &mut Value, name: &str, value: Value) -> Option<()> {
    if dst.get(name).is_some() {
        return None;
    }
    dst[name] = value;
    Some(())
}

fn append(dst: &mut Value, key: &str, values: &str) -> Option<()> {
    if dst.get(key).is_none() {
        dst[key] = json!([]);
    }
    dst[key]
        .as_array_mut()?
        .extend(values.split(',').map(|s| json!(s.trim())));
    Some(())
}

// Decode a self-contained profile. Subscription text must never reference
// a local path, even if it has the same spelling as an import argument.
pub(crate) fn profile(raw: &str, name: &str) -> Option<Value> {
    let mut node = json!({"name":name,"type":"wireguard"});
    let mut interface = false;
    let mut peers = Vec::new();
    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if !interface {
            if !line.eq_ignore_ascii_case("[interface]") {
                return None;
            }
            interface = true;
            continue;
        }
        if line.eq_ignore_ascii_case("[peer]") {
            peers.push(json!({}));
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let v = v.trim();
        let key = k.trim().to_ascii_lowercase();
        match peers.last_mut() {
            None => match key.as_str() {
                "address" => append(&mut node, "address", v)?,
                "privatekey" => put(&mut node, "private-key", json!(v))?,
                "mtu" => put(&mut node, "mtu", json!(v.parse::<u16>().ok()?))?,
                "reserved" => put(&mut node, "reserved", json!(v))?,
                _ => return None,
            },
            Some(peer) => match key.as_str() {
                "publickey" => put(peer, "public-key", json!(v))?,
                "presharedkey" => put(peer, "pre-shared-key", json!(v))?,
                "allowedips" => append(peer, "allowed-ips", v)?,
                "persistentkeepalive" => put(
                    peer,
                    "persistent-keepalive",
                    json!(if v.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        v.parse::<u16>().ok()?
                    }),
                )?,
                "endpoint" => {
                    let (host, port, _) = crate::share_link::endpoint(v, false).ok()?;
                    put(peer, "server", json!(host))?;
                    put(peer, "port", json!(port))?;
                }
                _ => return None,
            },
        }
    }
    if peers.iter().any(|p| p.get("allowed-ips").is_none()) {
        return None;
    }
    node["peers"] = json!(peers);
    Some(node)
}
