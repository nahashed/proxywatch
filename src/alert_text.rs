use crate::i18n::Language;

pub struct AlertText {
    pub internet_down: &'static str,
    pub internet_up: &'static str,
    pub delayed: &'static str,
    pub unknown_kind: &'static str,
    pub instance: &'static str,
    pub server_time: &'static str,
    pub purpose: &'static str,
    pub unspecified: &'static str,
    pub up: &'static str,
    pub down: &'static str,
    pub stage_address: &'static str,
    pub stage_handshake: &'static str,
    pub stage_volume: &'static str,
    pub stage_target: &'static str,
    pub node_states: &'static str,
    pub changed_nodes: &'static str,
    pub unnamed: &'static str,
    pub more: &'static str,
    pub stopped: &'static str,
    pub route: &'static str,
    pub route_probe_failed: &'static str,
    pub available: &'static str,
    pub of: &'static str,
    pub event: &'static str,
    pub start: &'static str,
    pub snapshot: &'static str,
    pub nodes: &'static str,
    pub switch: &'static str,
    pub failback: &'static str,
    pub outage: &'static str,
    pub main_direct: &'static str,
    pub main_proxy: &'static str,
    pub main_blocked: &'static str,
    pub recovery: &'static str,
    pub update_available: &'static str,
    pub service_route: &'static str,
    pub service: &'static str,
    pub direct: &'static str,
    pub direct_bypass: &'static str,
    pub subscription_expiring: &'static str,
    pub subscription_quota: &'static str,
    pub subscription_rejected: &'static str,
    pub subscription_notice: &'static str,
    pub profile_title: &'static str,
    pub expiry: &'static str,
    pub expiry_days: &'static str,
    pub quota: &'static str,
    pub quota_threshold: &'static str,
    pub refill: &'static str,
    pub hwid_reached: &'static str,
    pub hwid_unsupported: &'static str,
    pub device_limit: &'static str,
    pub notice_hidden: &'static str,
    pub volume_units: [&'static str; 7],
    pub unknown_time: &'static str,
    pub no_delivery: &'static str,
    pub unreachable: &'static str,
    pub rejected: &'static str,
    pub receipt: &'static str,
    pub unconfirmed: &'static str,
    pub sender: &'static str,
    pub recipient: &'static str,
    pub compose: &'static str,
    pub tls: &'static str,
    pub delivery: &'static str,
}

impl AlertText {
    pub fn failure(&self, stage: crate::storage::FailureStage) -> &'static str {
        use crate::storage::FailureStage;
        match stage {
            FailureStage::Address => self.stage_address,
            FailureStage::Handshake => self.stage_handshake,
            FailureStage::Volume => self.stage_volume,
            FailureStage::Target => self.stage_target,
        }
    }
}

pub fn alerts(language: Language) -> &'static AlertText {
    match language {
        Language::En => &include!("../locales/en/alerts.rs"),
        Language::Ru => &include!("../locales/ru/alerts.rs"),
    }
}
