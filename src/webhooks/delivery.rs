use super::{EVENTS, Route, Settings, Webhook};
use reqwest::{blocking::Client, redirect::Policy};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::VecDeque, fmt::Write, time::Duration};

const MAX_QUEUE: usize = 512;
const MAX_BODY: usize = 8192;
const MAX_AGE: u64 = 86400;

#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Queue(VecDeque<Delivery>);

#[derive(Serialize, Deserialize)]
struct Delivery {
    target: [u8; 32],
    event: Value,
    due: u64,
    failures: u8,
}

impl Delivery {
    fn expires(&self) -> u64 {
        self.event["at"]
            .as_u64()
            .unwrap_or_default()
            .saturating_add(MAX_AGE)
    }
}

impl Webhook {
    // A destination or route change must never redirect a queued event to a different
    // recipient. Reordering the list or rotating a secret preserves pending deliveries.
    fn target(&self) -> [u8; 32] {
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(&[u8::from(self.route == Route::Proxy)]);
        hash.update(self.url.as_bytes());
        hash.finish().as_ref().try_into().expect("SHA256 digest")
    }

    fn accepts(&self, kind: &str) -> bool {
        self.events.is_empty() || self.events.iter().any(|k| k == kind)
    }

    fn send(&self, proxy: Option<&Client>, event: &Value, now: u64, timeout: Duration) -> bool {
        let direct;
        let client = match self.route {
            Route::Direct => {
                let Ok(client) = Client::builder()
                    .no_proxy()
                    .redirect(Policy::none())
                    .build()
                else {
                    return false;
                };
                direct = client;
                &direct
            }
            // Session clients are pinned to their authenticated Xray inbound, with redirects off.
            Route::Proxy => match proxy {
                Some(client) => client,
                None => return false,
            },
        };
        let Some(kind) = event["type"].as_str() else {
            return false;
        };
        let Some(id) = event["id"].as_str() else {
            return false;
        };
        let Ok(body) = serde_json::to_vec(event) else {
            return false;
        };
        let signature = sign(self.secret.as_bytes(), now, &body);
        client
            .post(&self.url)
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .header("X-Proxywatch-Event", kind)
            .header("X-Proxywatch-Delivery", id)
            .header("X-Proxywatch-Signature", signature)
            .body(body)
            .send()
            .is_ok_and(|response| response.status().is_success())
    }
}

fn sign(secret: &[u8], now: u64, body: &[u8]) -> String {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, secret));
    ctx.update(format!("{now}.").as_bytes());
    ctx.update(body);
    let mut header = format!("t={now},v1=");
    for byte in ctx.sign().as_ref() {
        write!(&mut header, "{byte:02x}").expect("write to String");
    }
    header
}

impl Queue {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn deadline(&self) -> Option<u64> {
        self.0.iter().map(|item| item.due.min(item.expires())).min()
    }

    pub fn enqueue(&mut self, settings: &Settings, event: &Value) {
        let (Some(kind), Some(at)) = (event["type"].as_str(), event["at"].as_u64()) else {
            return;
        };
        if settings.webhooks.is_empty()
            || !EVENTS.contains(&kind)
            || event["id"].as_str().is_none()
            || event.to_string().len() > MAX_BODY
        {
            return;
        }
        for hook in settings.webhooks.iter().filter(|h| h.accepts(kind)) {
            if self.0.len() >= MAX_QUEUE {
                self.0.pop_front();
            }
            self.0.push_back(Delivery {
                target: hook.target(),
                event: event.clone(),
                due: at,
                failures: 0,
            });
        }
    }

    pub fn reconcile(&mut self, settings: &Settings, now: u64) {
        let hooks: Vec<_> = settings.webhooks.iter().map(|h| (h.target(), h)).collect();
        self.0.retain(|item| {
            item.expires() > now
                && item.event["type"].as_str().is_some_and(|kind| {
                    EVENTS.contains(&kind)
                        && (kind != "update.available"
                            || (settings.update_check_hours.is_some()
                                && item.event["data"]["version"]
                                    .as_str()
                                    .is_some_and(crate::update::newer)))
                        && hooks
                            .iter()
                            .any(|(target, hook)| item.target == *target && hook.accepts(kind))
                })
        });
        self.0.drain(..self.0.len().saturating_sub(MAX_QUEUE));
    }

    pub fn deliver_one(&mut self, settings: &Settings, proxy: Option<&Client>, now: u64) {
        self.reconcile(settings, now);
        let Some(index) = self.0.iter().position(|item| item.due <= now) else {
            return;
        };
        let mut item = self.0.remove(index).expect("queued delivery");
        let Some(hook) = settings.webhooks.iter().find(|h| h.target() == item.target) else {
            return;
        };
        if !hook.send(
            proxy,
            &item.event,
            now,
            Duration::from_secs(settings.timeout_seconds),
        ) {
            let delay = match item.failures {
                0 => 60,
                1 => 300,
                2 => 900,
                _ => 3600,
            };
            item.failures = item.failures.saturating_add(1);
            item.due = now.saturating_add(delay);
            if item.due < item.expires() {
                self.0.push_back(item);
            }
        }
    }
}
