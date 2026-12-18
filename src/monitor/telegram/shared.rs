//! Shared consumers keep their own cursor. Telegram discards a prefix for
//! everyone as soon as any consumer sends an offset beyond it.
use super::{Telegram, authorized};
use serde_json::Value;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Queue {
    initialized: bool,
    last: Option<i64>,
    restored: Option<i64>,
    pending: VecDeque<(i64, Instant)>,
    confirmed: Option<i64>,
    fast_until: Option<Instant>,
    repeated: bool,
}

impl Queue {
    // A compressed first response can hide other updates handled before a
    // restart. Never use this local watermark to acknowledge on peers' behalf.
    pub(super) fn restore(&mut self, id: i64) {
        self.restored = Some(id);
    }

    pub(super) fn latest(&self) -> Option<i64> {
        self.last.max(self.restored)
    }

    pub(super) fn offset(&mut self, now: Instant) -> Option<i64> {
        while let Some(&(id, seen)) = self.pending.front() {
            if now.duration_since(seen) < Duration::from_secs(30) {
                break;
            }
            self.pending.pop_front();
            self.confirmed = id.checked_add(1);
        }
        self.confirmed
    }

    pub(super) fn page(&mut self, now: Instant, mut updates: Vec<Value>) -> Vec<Value> {
        let baseline = !self.initialized;
        self.initialized = true;
        updates.retain(|update| {
            let Some(id) = update["update_id"].as_i64() else {
                return false;
            };
            if id < 0 || self.last.is_some_and(|last| last >= id) {
                return false;
            }
            self.last = Some(id);
            self.pending.push_back((id, now));
            !baseline && self.restored.is_none_or(|seen| id > seen)
        });
        updates
    }

    pub(super) fn accelerate(&mut self, now: Instant) {
        self.fast_until = Some(now + Duration::from_secs(60));
    }

    pub(super) fn delay(&mut self, now: Instant, count: usize, jitter_ms: u16) -> Duration {
        // Telegram may return only the oldest item if peers queried together.
        if count == 1 && !self.repeated {
            self.repeated = true;
            return Duration::from_millis(700);
        }
        self.repeated = false;
        if self.fast_until.is_some_and(|until| now < until) {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(4000 + u64::from(jitter_ms))
        }
    }
}

pub(super) fn jitter() -> u16 {
    ring::rand::generate::<[u8; 2]>(&ring::rand::SystemRandom::new())
        .map(|bytes| u16::from_le_bytes(bytes.expose()) % 2001)
        .unwrap_or(1000)
}

pub(super) fn collision(description: &str) -> bool {
    description.contains("terminated by other getUpdates")
}

// Routing only. The random, user-bound menu token still authorizes actions.
pub(super) fn tag(name: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(super) fn encode(tag: &str, data: &str) -> String {
    let encoded = format!("pw1:{tag}:{data}");
    debug_assert!(encoded.len() <= 64);
    encoded
}

pub(super) struct Address {
    pub(super) owner: u64,
    pub(super) data: String,
    pub(super) targeted: bool,
    pub(super) expired: bool,
}

pub(super) fn address(
    config: &Telegram,
    update: &Value,
    username: &str,
    name: &str,
) -> Option<Address> {
    let (owner, raw) = authorized(config, update, Some(username))?;
    let mut data = raw;
    let mut expired = false;
    let targeted = if update["callback_query"].is_object() {
        if let Some(tagged) = raw.strip_prefix("pw1:") {
            let (recipient, button) = tagged.split_once(':')?;
            if recipient != tag(name) {
                return None;
            }
            data = button;
            true
        } else {
            expired = !matches!(raw, "pw:status" | "pw:nodes" | "pw:services");
            false
        }
    } else {
        let text = update["message"]["text"].as_str()?;
        let selector = text
            .split_once(char::is_whitespace)
            .map_or("", |(_, s)| s.trim());
        if !name.to_lowercase().contains(&selector.to_lowercase()) {
            return None;
        }
        !selector.is_empty()
    };
    Some(Address {
        owner,
        data: data.to_owned(),
        targeted,
        expired,
    })
}
