use crate::runtime_text::message;
use crate::subscription_identity::HwidMode;
use anyhow::{Context, Result, ensure};
use reqwest::{
    Url,
    blocking::{Client, RequestBuilder},
    header::HeaderValue,
};
use ring::hmac;
use std::{fmt::Write, fs, io};
use zeroize::Zeroizing;

pub fn redirect_policy(enabled: bool) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if allows_redirect(attempt.url(), attempt.previous(), enabled) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

fn allows_redirect(next: &Url, previous: &[Url], enabled: bool) -> bool {
    previous.len() <= 4
        && matches!(next.scheme(), "https" | "http")
        && next.username().is_empty()
        && next.password().is_none()
        && !(next.scheme() == "http" && previous.iter().any(|url| url.scheme() == "https"))
        && (!enabled
            || previous
                .first()
                .is_some_and(|source| next.scheme() == "https" && next.origin() == source.origin()))
}

#[cfg(any(target_os = "android", target_os = "macos"))]
fn os_version() -> Option<String> {
    #[cfg(target_os = "macos")]
    let (command, argument) = ("/usr/bin/sw_vers", "-productVersion");
    #[cfg(target_os = "android")]
    let (command, argument) = ("/system/bin/getprop", "ro.build.version.release");
    let output = std::process::Command::new(command)
        .arg(argument)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

#[cfg(not(any(target_os = "android", target_os = "macos")))]
fn os_version() -> Option<String> {
    fs::read_to_string("/etc/os-release")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_ID="))
        .map(|s| s.trim().trim_matches(['"', '\'']).to_owned())
}

pub fn device_request(
    client: &Client,
    url: Url,
    mode: &HwidMode,
    model: &str,
) -> Result<RequestBuilder> {
    let mut request = request(client, url, mode)?;
    if !mode.enabled() {
        return Ok(request);
    }
    static VERSION: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "android" => "Android",
        _ => "Linux",
    };
    for (name, value) in [
        ("x-device-os", Some(os)),
        ("x-device-model", Some(model)),
        ("x-ver-os", VERSION.get_or_init(os_version).as_deref()),
    ] {
        if let Some(text) = value.filter(|s| !s.is_empty()) {
            let mut header = HeaderValue::from_bytes(text.as_bytes())?;
            header.set_sensitive(true);
            request = request.header(name, header);
        }
    }
    Ok(request)
}

fn request(client: &Client, url: Url, mode: &HwidMode) -> Result<RequestBuilder> {
    match mode {
        HwidMode::Toggle(false) => Ok(client.get(url)),
        HwidMode::Custom(value) => {
            mode.validate()?;
            request_with_header(client, url, value)
        }
        HwidMode::Toggle(true) => prepare(client, url, true, machine_id),
    }
}

#[cfg(not(any(target_os = "android", target_os = "macos")))]
fn machine_id() -> io::Result<String> {
    fs::read_to_string("/etc/machine-id")
}

#[cfg(any(target_os = "android", target_os = "macos"))]
fn machine_id() -> io::Result<String> {
    let paths = crate::storage::Paths::resolve(None).map_err(io::Error::other)?;
    paths.ensure_directory().map_err(io::Error::other)?;
    installation_seed(paths.directory())
}

#[cfg(any(test, target_os = "android", target_os = "macos"))]
fn installation_seed(directory: &std::path::Path) -> io::Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::io::Write;
    let path = directory.join("hwid-seed");
    match fs::read_to_string(&path) {
        Ok(value) => return Ok(value),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other(message!(hwid_unavailable)))?;
    let value: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(value.as_bytes())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(&path) {
        Ok(_) => Ok(value),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            fs::read_to_string(path)
        }
        Err(error) => Err(error.error),
    }
}

fn prepare(
    client: &Client,
    url: Url,
    enabled: bool,
    read_machine_id: impl FnOnce() -> io::Result<String>,
) -> Result<RequestBuilder> {
    if !enabled {
        return Ok(client.get(url));
    }
    ensure!(url.scheme() == "https", message!(hwid_https));
    let machine_id = Zeroizing::new(read_machine_id().context(message!(hwid_unavailable))?);
    let id = machine_id.trim_end_matches('\n');
    ensure!(
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && id.bytes().any(|c| c != b'0'),
        message!(hwid_unavailable)
    );

    // Scope the pseudonym to the application and origin, independent of subscription tokens.
    let key = hmac::Key::new(hmac::HMAC_SHA256, id.as_bytes());
    let mut context = hmac::Context::with_key(&key);
    context.update(b"proxywatch/subscription-hwid/v1\0");
    context.update(url.origin().ascii_serialization().as_bytes());
    let tag = context.sign();
    let mut hex = String::with_capacity(tag.as_ref().len() * 2);
    for byte in tag.as_ref() {
        write!(hex, "{byte:02x}")?;
    }
    request_with_header(client, url, &hex)
}

fn request_with_header(client: &Client, url: Url, value: &str) -> Result<RequestBuilder> {
    ensure!(url.scheme() == "https", message!(hwid_https));
    let mut header = HeaderValue::from_str(value)?;
    header.set_sensitive(true);
    Ok(client.get(url).header("x-hwid", header))
}

#[cfg(test)]
#[path = "../tests/unit/subscription_hwid.rs"]
mod tests;
