use super::{Event, Settings, State, source_options};
use crate::subscription::Metadata;
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionWatch {
    source: String,
    expiry: Option<(u64, u64)>,
    quota: Option<u64>,
    rejected: bool,
    notice: Option<String>,
    pub pending: Vec<Event>,
    pub attempted_at: Option<u64>,
}

impl State {
    pub(super) fn restore_watch(&mut self, settings: &Settings) {
        use base64::Engine as _;
        use ring::digest::{SHA256, digest};
        let bytes = serde_json::to_vec(&(
            &settings.subscription_url,
            &settings.subscription_hwid,
            source_options(settings),
        ))
        .expect("subscription identity serializes");
        let source = base64::engine::general_purpose::STANDARD.encode(digest(&SHA256, &bytes));
        if self.subscription_alerts.source != source {
            self.subscription = None;
            self.subscription_notices.clear();
            self.subscription_alerts = SubscriptionWatch {
                source,
                ..Default::default()
            };
        }
        let thresholds = &settings.subscription_alerts;
        self.subscription_alerts
            .pending
            .retain(|event| match event.kind.as_str() {
                "subscription_expiring" => event
                    .threshold
                    .is_some_and(|n| thresholds.expire_days.contains(&n)),
                "subscription_quota" => event
                    .threshold
                    .is_some_and(|n| thresholds.traffic_percent.contains(&n)),
                _ => true,
            });
        if settings.telegram.is_none() && settings.smtp.is_none() {
            self.subscription_alerts.pending.clear();
        }
    }

    fn panel_event(&mut self, settings: &Settings, at: u64, kind: &str, threshold: Option<u64>) {
        // Store only the last undelivered event of each kind. Never copy private panel links.
        let mut metadata = self.subscription.clone().unwrap_or_default();
        metadata.profile_web_page_url = None;
        metadata.support_url = None;
        metadata.announce = if kind == "subscription_notice" {
            self.subscription_alerts.notice.clone()
        } else {
            None
        };
        let event = Event {
            kind: kind.to_owned(),
            at,
            threshold,
            subscription: Some(metadata),
            ..Event::default()
        };
        if settings.telegram.is_some() || settings.smtp.is_some() {
            let pending = &mut self.subscription_alerts.pending;
            pending.retain(|e| e.kind != kind);
            pending.push(event.clone());
        }
        self.history.push(event);
    }

    pub(super) fn check_expiry(&mut self, settings: &Settings, at: u64) {
        let Some(expiry) = self.subscription.as_ref().and_then(|m| m.expire_at) else {
            return;
        };
        let days = settings
            .subscription_alerts
            .expire_days
            .iter()
            .copied()
            .filter(|days| expiry.saturating_sub(at) <= days * 86400)
            .min();
        let watch = &mut self.subscription_alerts;
        let previous = watch.expiry;
        watch.expiry = days.map(|days| (expiry, days));
        match days {
            None => watch.pending.retain(|e| e.kind != "subscription_expiring"),
            Some(days) if previous.is_none_or(|(_, sent)| sent != days) => {
                self.panel_event(settings, at, "subscription_expiring", Some(days));
            }
            // Some panels recalculate the timestamp on every refresh.
            Some(_) if previous != watch.expiry => {
                for event in &mut watch.pending {
                    if event.kind == "subscription_expiring"
                        && let Some(profile) = &mut event.subscription
                    {
                        profile.expire_at = Some(expiry);
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn update_panel(
        &mut self,
        settings: &Settings,
        metadata: Option<Metadata>,
        notices: Vec<String>,
        at: u64,
    ) {
        let old = self.subscription.take().unwrap_or_default();
        let current = metadata.clone().unwrap_or_default();
        self.subscription = metadata;
        self.subscription_notices = notices;
        let watch = &mut self.subscription_alerts;
        if current.expire_at.is_none() {
            watch.pending.retain(|e| e.kind != "subscription_expiring");
        }
        if current.total_bytes != old.total_bytes
            || current.refill_at != old.refill_at
            || current
                .used_bytes
                .zip(old.used_bytes)
                .is_some_and(|(new, prev)| new < prev)
        {
            watch.quota = None;
            watch.pending.retain(|e| e.kind != "subscription_quota");
        }
        if current.rejected() != watch.rejected {
            watch.rejected = current.rejected();
            if current.rejected() {
                self.panel_event(settings, at, "subscription_rejected", None);
            } else {
                self.subscription_alerts
                    .pending
                    .retain(|e| e.kind != "subscription_rejected");
            }
        }
        let notice = if current.rejected() {
            None
        } else {
            current
                .announce
                .or_else(|| self.subscription_notices.first().cloned())
        };
        if self.subscription_alerts.notice != notice {
            self.subscription_alerts.notice = notice;
            self.subscription_alerts
                .pending
                .retain(|e| e.kind != "subscription_notice");
            if self.subscription_alerts.notice.is_some() {
                self.panel_event(settings, at, "subscription_notice", None);
            }
        }
        if let (Some(used), Some(total)) = (current.used_bytes, current.total_bytes)
            && total > 0
            && let Some(percent) = settings
                .subscription_alerts
                .traffic_percent
                .iter()
                .copied()
                .filter(|&v| u128::from(used) * 100 >= u128::from(total) * u128::from(v))
                .max()
            && self
                .subscription_alerts
                .quota
                .is_none_or(|last| percent > last)
        {
            self.subscription_alerts.quota = Some(percent);
            self.panel_event(settings, at, "subscription_quota", Some(percent));
        }
        self.check_expiry(settings, at);
    }
}
