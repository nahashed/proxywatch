use super::{Settings, subscription_url};
use crate::share_link::decode_base64;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Metadata {
    pub title: Option<String>,
    pub announce: Option<String>,
    pub used_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_at: Option<u64>,
    pub refill_at: Option<u64>,
    pub update_interval_seconds: Option<u64>,
    pub hwid_active: Option<bool>,
    pub hwid_not_supported: bool,
    pub hwid_max_devices_reached: bool,
    pub hwid_limit_enabled: Option<bool>,
    pub hwid_limit: Option<u64>,
    // Either URL can contain a subscription token. Keep them out of log and status output.
    pub support_url: Option<String>,
    pub profile_web_page_url: Option<String>,
}

fn number(raw: &str) -> Option<u64> {
    let text = raw.trim();
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

fn timestamp(value: u64) -> Option<u64> {
    let secs = if value > 32_000_000_000 {
        value / 1000
    } else {
        value
    };
    (1..=253_402_300_799).contains(&secs).then_some(secs)
}

fn flag(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn header(headers: &HeaderMap, key: &str) -> Option<String> {
    let raw = std::str::from_utf8(headers.get(key)?.as_bytes())
        .ok()?
        .trim();
    if raw.len() > 4096 {
        return None;
    }
    match raw.strip_prefix("base64:") {
        Some(encoded) => decode_base64(encoded.trim()),
        None => Some(raw.to_owned()),
    }
}

fn public_text(text: &str, limit: usize) -> Option<String> {
    if text.contains("://")
        || text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r'))
    {
        return None;
    }
    let text = text.lines().map(str::trim).collect::<Vec<_>>().join(" ");
    let text = text.trim();
    (!text.is_empty()
        && text.chars().count() <= limit
        && text.chars().all(|ch| {
            !ch.is_control() && !matches!(ch,'\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }))
    .then(|| text.to_owned())
}

impl Metadata {
    pub(super) fn read(headers: &HeaderMap) -> Option<Self> {
        let get = |key| header(headers, key);
        let link = |key| get(key).filter(|s| subscription_url(s, false).is_ok());
        let enabled = |key| get(key).as_deref().and_then(flag);
        let count = |key| get(key).as_deref().and_then(number);
        let mut meta = Self {
            title: get("profile-title").and_then(|s| public_text(&s, 150)),
            announce: get("announce").and_then(|s| public_text(&s, 512)),
            support_url: link("support-url"),
            profile_web_page_url: link("profile-web-page-url"),
            update_interval_seconds: count("profile-update-interval")
                .and_then(|hours| hours.checked_mul(3600))
                .map(|seconds| seconds.clamp(300, 2_592_000)),
            refill_at: count("subscription-refill-date").and_then(timestamp),
            hwid_active: enabled("x-hwid-active"),
            hwid_not_supported: enabled("x-hwid-not-supported").unwrap_or(false),
            hwid_max_devices_reached: enabled("x-hwid-max-devices-reached").unwrap_or(false),
            hwid_limit_enabled: enabled("x-hwid-limit"),
            hwid_limit: count("x-hwid-limit"),
            ..Self::default()
        };
        if let Some(info) = get("subscription-userinfo") {
            let mut upload = None;
            let mut download = None;
            for pair in info.split(';') {
                let Some((key, raw)) = pair.split_once('=') else {
                    continue;
                };
                let Some(value) = number(raw) else {
                    continue;
                };
                match key.trim().to_ascii_lowercase().as_str() {
                    "upload" => upload = Some(value),
                    "download" => download = Some(value),
                    "total" => meta.total_bytes = (value != 0).then_some(value),
                    "expire" => meta.expire_at = timestamp(value),
                    _ => (),
                }
            }
            meta.used_bytes = match (upload, download) {
                (Some(up), Some(down)) => up.checked_add(down),
                _ => upload.or(download),
            };
        }
        (meta != Self::default()).then_some(meta)
    }

    pub fn refresh_seconds(&self, settings: &Settings) -> u64 {
        if settings.honor_profile_update_interval
            && let Some(seconds) = self.update_interval_seconds
        {
            seconds.clamp(300, 2_592_000)
        } else {
            settings.refresh_seconds
        }
    }

    pub fn rejected(&self) -> bool {
        self.hwid_max_devices_reached || self.hwid_not_supported
    }
}

#[cfg(test)]
#[path = "../../tests/unit/subscription_metadata.rs"]
mod tests;
