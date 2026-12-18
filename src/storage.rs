use crate::runtime_text::message;
use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    env, fs,
    fs::File,
    io::Write,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};
use tempfile::NamedTempFile;

pub const PRESETS: &[(&str, &str)] = &include!("../data/check-presets.ron");
pub const MAX_DIAGNOSTIC_INTERVAL_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum DiagnosticResource {
    Url(String),
    Scheduled { url: String, interval_seconds: u64 },
}

impl DiagnosticResource {
    pub fn url(&self) -> &str {
        match self {
            Self::Url(url) | Self::Scheduled { url, .. } => url,
        }
    }

    pub fn interval_seconds(&self) -> Option<u64> {
        match self {
            Self::Url(_) => None,
            Self::Scheduled {
                interval_seconds, ..
            } => Some(*interval_seconds),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telegram {
    pub token: String,
    pub chat_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub control: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
}

impl Telegram {
    pub fn validate_token(token: &str) -> Result<()> {
        ensure!(
            token.split_once(':').is_some_and(|(id, secret)| {
                !id.is_empty()
                    && id.bytes().all(|ch| ch.is_ascii_digit())
                    && !secret.is_empty()
                    && secret
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
            }),
            message!(telegram_token_format)
        );
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: String,
}

pub const MAX_NOTIFICATION_INTERVAL_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationMode {
    #[default]
    Summary,
    Changes,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineMode {
    // Preserve old settings on input, but always write the canonical mode.
    #[default]
    #[serde(alias = "per-node")]
    Single,
}

pub const MAX_DRAIN_SECONDS: u64 = 86_400;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl ProxyAuth {
    fn valid(&self) -> bool {
        // RFC 1929 uses single-byte lengths. HTTP Basic reserves ':' in the username.
        !self.username.contains(':')
            && [&self.username, &self.password].into_iter().all(|value| {
                value.len() <= 255
                    && !value.trim().is_empty()
                    && !value.chars().any(char::is_control)
            })
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RefreshRoute {
    #[default]
    Auto,
    Direct,
    Proxy,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeCheck {
    pub url: String,
    #[serde(default = "default_bytes")]
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_kbps: Option<u64>,
    #[serde(default = "default_volume_interval")]
    pub interval_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceVolume {
    pub url: String,
    #[serde(default = "default_bytes")]
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_kbps: Option<u64>,
}

fn default_bytes() -> u64 {
    262144
}
fn default_volume_interval() -> u64 {
    900
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscriptionAlerts {
    pub expire_days: Vec<u64>,
    pub traffic_percent: Vec<u64>,
}

impl Default for SubscriptionAlerts {
    fn default() -> Self {
        Self {
            expire_days: vec![7, 3, 1],
            traffic_percent: vec![80, 95],
        }
    }
}

impl SubscriptionAlerts {
    fn valid(&self) -> bool {
        [(&self.expire_days, 3650), (&self.traffic_percent, 100)]
            .into_iter()
            .all(|(values, max)| {
                values.len() <= 32
                    && values
                        .iter()
                        .enumerate()
                        .all(|(i, v)| (1..=max).contains(v) && !values[..i].contains(v))
            })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub update_check_hours: Option<std::num::NonZeroU32>,
    pub api: crate::api::Config,
    pub metrics_listen: Option<String>,
    pub clash_api: Option<crate::api::clash::Config>,
    pub webhooks: Vec<crate::webhooks::Webhook>,
    pub language: crate::i18n::Language,
    pub instance_name: String,
    pub instance_description: String,
    pub time_zone: Option<String>,
    pub subscription_url: String,
    pub subscription_format: crate::subscription::Format,
    pub subscription_user_agent: Option<String>,
    pub fallback_subscription_urls: Vec<String>,
    pub manual_links: Vec<String>,
    pub resolve_doh: Option<String>,
    pub subscription_hwid: crate::subscription_identity::HwidMode,
    pub balance: crate::single::balance::Balance,
    pub fixed_node: Option<String>,
    pub node_filter: crate::node_filter::NodeFilter,
    pub excluded_nodes: Vec<String>,
    pub node_bypass: BTreeMap<String, String>,
    pub listen_address: IpAddr,
    pub proxy_auth: Option<ProxyAuth>,
    pub drain_seconds: u64,
    pub connection_pacing: Option<crate::relay::ConnectionPacing>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub udp: bool,
    pub sniffing: bool,
    pub engine_mode: EngineMode,
    pub intercept: Option<crate::intercept::Intercept>,
    pub tun: Option<crate::tun::Tun>,
    pub direct_bypass: Option<crate::routing::DirectBypass>,
    pub allow_direct: bool,
    pub routing: crate::routing::Routing,
    pub services: Vec<crate::routing::Service>,
    pub geo_dir: Option<String>,
    pub geo_update: Option<crate::geo::Config>,
    pub internet_check_urls: Vec<String>,
    pub check_url: String,
    pub control_url: String,
    pub freeze_backoff_seconds: Vec<u64>,
    pub volume_check: Option<VolumeCheck>,
    pub diagnostic_urls: Vec<DiagnosticResource>,
    pub interval_seconds: u64,
    pub reserve_interval_seconds: u64,
    pub failure_threshold: u32,
    pub timeout_seconds: u64,
    pub honor_profile_update_interval: bool,
    pub refresh_route: RefreshRoute,
    pub device_model: Option<String>,
    pub subscription_alerts: SubscriptionAlerts,
    pub refresh_seconds: u64,
    pub xray_binary: String,
    pub notification_interval_seconds: u64,
    pub notification_mode: NotificationMode,
    pub telegram: Option<Telegram>,
    pub smtp: Option<Smtp>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            update_check_hours: None,
            api: Default::default(),
            metrics_listen: None,
            clash_api: None,
            webhooks: Vec::new(),
            language: crate::i18n::Language::default(),
            instance_name: hostname::get()
                .ok()
                .and_then(|name| name.into_string().ok())
                .filter(|name| valid_label(name, 64) && !name.trim().is_empty())
                .unwrap_or_else(|| "Proxywatch".into()),
            instance_description: String::new(),
            time_zone: None,
            subscription_url: String::new(),
            subscription_format: crate::subscription::Format::Auto,
            subscription_user_agent: None,
            fallback_subscription_urls: Vec::new(),
            manual_links: Vec::new(),
            resolve_doh: None,
            subscription_hwid: crate::subscription_identity::HwidMode::default(),
            balance: Default::default(),
            fixed_node: None,
            node_filter: Default::default(),
            excluded_nodes: Vec::new(),
            node_bypass: BTreeMap::new(),
            listen_address: Ipv4Addr::LOCALHOST.into(),
            proxy_auth: None,
            drain_seconds: 600,
            connection_pacing: None,
            http_port: Some(10809),
            socks_port: Some(10808),
            mixed_port: None,
            udp: false,
            sniffing: false,
            engine_mode: EngineMode::default(),
            intercept: None,
            tun: None,
            direct_bypass: None,
            allow_direct: false,
            routing: crate::routing::Routing::default(),
            services: Vec::new(),
            geo_dir: None,
            geo_update: None,
            internet_check_urls: Vec::new(),
            check_url: PRESETS[0].1.into(),
            freeze_backoff_seconds: vec![120, 600],
            volume_check: None,
            control_url: "https://www.gstatic.com/generate_204".into(),
            diagnostic_urls: Vec::new(),
            interval_seconds: 30,
            reserve_interval_seconds: 900,
            failure_threshold: 3,
            timeout_seconds: 8,
            honor_profile_update_interval: true,
            refresh_route: RefreshRoute::Auto,
            device_model: None,
            subscription_alerts: SubscriptionAlerts::default(),
            refresh_seconds: 3600,
            xray_binary: crate::xray_binary::default_binary(),
            notification_interval_seconds: 1800,
            notification_mode: NotificationMode::default(),
            telegram: None,
            smtp: None,
        }
    }
}

fn valid_label(value: &str, limit: usize) -> bool {
    value.chars().count() <= limit
        && !value.contains("://")
        && !value.chars().any(|ch| {
            ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub(crate) fn validate_ports(ports: [Option<u16>; 3]) -> Result<()> {
    ensure!(ports.iter().any(Option::is_some), message!(enable_listener));
    ensure!(
        ports
            .iter()
            .enumerate()
            .all(|(i, &port)| port.is_none() || (port != Some(0) && !ports[..i].contains(&port))),
        message!(different_ports)
    );
    Ok(())
}

impl Settings {
    pub fn ports(&self) -> [Option<u16>; 3] {
        [self.http_port, self.socks_port, self.mixed_port]
    }

    pub fn service_listeners(&self) -> impl Iterator<Item = (&'static str, u16)> {
        self.services.iter().flat_map(|service| service.listeners())
    }

    pub fn proxy_ports(&self) -> impl Iterator<Item = u16> {
        self.ports()
            .into_iter()
            .flatten()
            .chain(self.service_listeners().map(|(_, port)| port))
    }

    pub fn allows_node(&self, name: &str) -> bool {
        self.fixed_node.as_deref().is_none_or(|fixed| fixed == name)
            && self.node_filter.allows(name)
            && !self.excluded_nodes.iter().any(|excluded| excluded == name)
    }

    // Pre-existing configurations with a malformed Telegram token can still use SMTP.
    pub fn validate_for_save(&self) -> Result<()> {
        self.validate()?;
        // Keep older configurations readable so conflicting pins can be corrected.
        crate::routing::validate_pins(self)?;
        if let Some(config) = &self.intercept {
            config.preflight()?;
        }
        crate::subscription::device::validate_for_save(self)?;
        if let Some(telegram) = &self.telegram {
            Telegram::validate_token(&telegram.token)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(config) = &self.geo_update {
            config.validate()?;
        }
        crate::api::validate(self)?;
        crate::webhooks::validate(self)?;
        ensure!(
            !self.instance_name.trim().is_empty()
                && valid_label(&self.instance_name, 64)
                && valid_label(&self.instance_description, 160),
            message!(invalid_labels)
        );
        ensure!(
            self.time_zone
                .as_deref()
                .is_none_or(|value| crate::server_time::configured_zone(value).is_some()),
            message!(invalid_time_zone)
        );
        let mut names = std::collections::HashSet::new();
        ensure!(
            self.excluded_nodes.len() <= 512
                && self
                    .fixed_node
                    .iter()
                    .chain(&self.excluded_nodes)
                    .all(|name| crate::subscription::valid_node_name(name) && names.insert(name)),
            message!(invalid_node_selection)
        );
        ensure!(
            self.node_bypass.len() <= 512
                && self.node_bypass.iter().all(|(name, mode)| {
                    crate::subscription::valid_node_name(name)
                        && !name.contains("://")
                        && mode == "fragment"
                }),
            message!(invalid_node_bypass)
        );
        ensure!(
            self.listen_address.is_loopback() || self.proxy_auth.is_some(),
            message!(proxy_auth_required)
        );
        ensure!(
            self.proxy_auth.as_ref().is_none_or(ProxyAuth::valid),
            message!(invalid_proxy_auth)
        );
        ensure!(
            self.connection_pacing
                .is_none_or(|limit| limit.window_ms > 0 && limit.max_new > 0),
            message!(invalid_pacing)
        );
        ensure!(
            self.drain_seconds <= MAX_DRAIN_SECONDS,
            message!(invalid_drain, MAX_DRAIN_SECONDS)
        );
        ensure!(
            self.subscription_alerts.valid(),
            message!(invalid_subscription_alerts)
        );
        ensure!(
            self.device_model
                .as_ref()
                .is_none_or(|model| !model.trim().is_empty()
                    && model.len() <= 255
                    && !model.chars().any(char::is_control)),
            message!(invalid_device_model)
        );
        self.validate_filters()?;
        crate::subscription::validate_sources(self)?;
        ensure!(
            self.freeze_backoff_seconds
                .iter()
                .all(|v| (1..=MAX_DIAGNOSTIC_INTERVAL_SECONDS).contains(v))
                && self.freeze_backoff_seconds.is_sorted(),
            message!(invalid_backoff)
        );
        if let Some(check) = &self.volume_check {
            ensure!(
                check.bytes > 0
                    && check.min_kbps != Some(0)
                    && (1..=MAX_DIAGNOSTIC_INTERVAL_SECONDS).contains(&check.interval_seconds),
                message!(invalid_volume)
            );
        }
        let samples = self.services.iter().filter_map(|s| s.volume_check.as_ref());
        ensure!(
            samples
                .clone()
                .all(|v| v.bytes > 0 && v.min_kbps != Some(0)),
            message!(invalid_volume)
        );
        ensure!(self.internet_check_urls.len() <= 4, message!(invalid_urls));
        for raw in [self.check_url.as_str(), self.control_url.as_str()]
            .into_iter()
            .chain(samples.map(|v| v.url.as_str()))
            .chain(self.volume_check.iter().map(|v| v.url.as_str()))
            .chain(self.internet_check_urls.iter().map(String::as_str))
            .chain(self.diagnostic_urls.iter().map(DiagnosticResource::url))
        {
            ensure!(!raw.chars().any(char::is_control), message!(invalid_urls));
            let url = reqwest::Url::parse(raw).ok();
            ensure!(
                url.is_some_and(|u| matches!(u.scheme(), "https" | "http")
                    && u.has_host()
                    && u.username().is_empty()
                    && u.password().is_none()),
                message!(invalid_urls)
            );
        }
        let mut intervals = BTreeMap::new();
        for resource in &self.diagnostic_urls {
            let seconds = resource.interval_seconds().unwrap_or(self.interval_seconds);
            ensure!(
                (1..=MAX_DIAGNOSTIC_INTERVAL_SECONDS).contains(&seconds)
                    && intervals
                        .insert(resource.url(), seconds)
                        .is_none_or(|old| old == seconds),
                message!(diagnostic_interval)
            );
        }
        validate_ports(self.ports())?;
        if let Some(config) = &self.intercept {
            config.validate(self)?;
        }
        if let Some(tun) = &self.tun {
            tun.validate()?;
        }
        crate::routing::validate(self)?;
        ensure!(
            !self.udp
                || (self.listen_address.is_loopback()
                    && (self.socks_port.is_some() || self.mixed_port.is_some())),
            message!(udp_requires_loopback)
        );
        ensure!(
            (1..=86400).contains(&self.interval_seconds)
                && (1..=86400).contains(&self.reserve_interval_seconds)
                && (1..=300).contains(&self.timeout_seconds)
                && (1..=100).contains(&self.failure_threshold)
                && (1..=2_592_000).contains(&self.refresh_seconds)
                && (1..=MAX_NOTIFICATION_INTERVAL_SECONDS)
                    .contains(&self.notification_interval_seconds),
            message!(invalid_intervals)
        );
        ensure!(
            !self.xray_binary.trim().is_empty() && self.diagnostic_urls.len() <= 16,
            message!(invalid_diagnostics)
        );
        if let Some(t) = &self.telegram {
            ensure!(
                !t.token.trim().is_empty() && !t.chat_id.trim().is_empty(),
                message!(telegram_credentials)
            );
            ensure!(!t.shared || t.control, message!(telegram_shared_control));
            if t.control {
                Telegram::validate_token(&t.token)?;
                ensure!(
                    t.chat_id
                        .parse::<i64>()
                        .is_ok_and(|id| id != 0 && id.to_string() == t.chat_id),
                    message!(telegram_control_chat)
                );
            }
        }
        if let Some(s) = &self.smtp {
            ensure!(
                !s.host.trim().is_empty()
                    && s.port != 0
                    && s.from.parse::<lettre::Address>().is_ok()
                    && s.to.parse::<lettre::Address>().is_ok()
                    && (s.username.is_empty() == s.password.is_empty()),
                message!(smtp_settings)
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceReason {
    NodeCheckFailed,
    AllNodesDown,
    NodeRecovered,
    DirectCheckFailed,
    DirectAvailable,
    NoRoute,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<crate::intercept::FirewallIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intercept_checks: Option<crate::intercept::Checks>,
    pub at: u64,
    pub kind: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub active: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_probe: Option<bool>,
    pub available: usize,
    pub total: usize,
    pub started_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription: Option<crate::subscription::Metadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u64>,
    pub changes: Vec<(String, bool)>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub failure_stages: BTreeMap<String, FailureStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_reason: Option<ServiceReason>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub main_direct: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub service_direct: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub service_was_direct: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub service_direct_bypass: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub service_was_direct_bypass: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailureStage {
    Address,
    Handshake,
    Volume,
    Target,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeHealth {
    pub failure_stage: Option<FailureStage>,
    pub retry_at: Option<u64>,
    pub freezes: usize,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub available: Option<bool>,
    pub since: u64,
    pub checked_at: u64,
    pub latency_ms: Option<u64>,
    pub failures: u32,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceState {
    pub active: Option<String>,
    pub preferred: Option<String>,
    pub available: bool,
    pub direct: bool,
    pub direct_bypass: bool,
    pub checked_at: u64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramControl {
    #[default]
    Disabled,
    Running,
    Conflict,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intercept_checks: Option<crate::intercept::Checks>,
    pub intercept: crate::intercept::Status,
    pub telegram_control: TelegramControl,
    // Bot ID digest, last update seen and snapshot time. No message contents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_cursor: Option<(String, i64, u64)>,
    pub update: crate::update::Watch,
    pub geo_update: Option<crate::geo::Watch>,
    pub active_sessions: BTreeMap<String, usize>,
    #[serde(skip)]
    pub pacing: crate::relay::PacingStats,
    pub paused: bool,
    pub main_direct: bool,
    pub webhooks: crate::webhooks::Queue,
    pub endpoints: Vec<serde_json::Value>,
    pub services: BTreeMap<String, ServiceState>,
    pub pending_services: Vec<Event>,
    pub service_attempted_at: Option<u64>,
    pub active: Option<String>,
    pub status: String,
    pub internet: Option<bool>,
    pub last_probe: Option<bool>,
    pub diagnostics: BTreeMap<String, bool>,
    pub diagnostic_checked_at: BTreeMap<String, u64>,
    #[serde(skip_serializing)]
    pub history: Vec<Event>,
    #[serde(skip)]
    pub(crate) saved_history: usize,
    pub nodes: BTreeMap<String, NodeHealth>,
    pub preferred: Option<String>,
    pub started_at: u64,
    pub updated_at: u64,
    pub outage: bool,
    pub pending: Vec<Event>,
    pub notification_attempted_at: Option<u64>,
    pub skipped: Vec<crate::subscription::SkippedNode>,
    pub subscription: Option<crate::subscription::Metadata>,
    pub subscription_alerts: crate::monitor::SubscriptionWatch,
    pub subscription_notices: Vec<String>,
}

pub struct Paths {
    directory: PathBuf,
    flash_writer: Mutex<Option<Connection>>,
}

const HISTORY_WINDOW: usize = 500;
const READ_SNAPSHOT: &str = include_str!("../data/sql/read-snapshot.sql");

fn write_snapshot(transaction: &Transaction<'_>, state: &State) -> Result<()> {
    transaction.execute(
        include_str!("../data/sql/upsert-snapshot.sql"),
        [serde_json::to_string(state)?],
    )?;
    let mut statement = transaction.prepare(include_str!("../data/sql/insert-event.sql"))?;
    for event in state
        .history
        .get(state.saved_history..)
        .context(message!(truncated_history))?
    {
        statement.execute(params![event.at, event.kind, serde_json::to_string(event)?])?;
    }
    Ok(())
}

pub(crate) const ENTWARE_DATA: &str = "/opt/etc/proxywatch";

pub(crate) fn temporary_directory() -> PathBuf {
    if crate::ENTWARE {
        PathBuf::from("/opt/tmp")
    } else {
        env::temp_dir()
    }
}

impl Paths {
    pub fn directory(&self) -> &std::path::Path {
        &self.directory
    }

    pub fn resolve(directory: Option<PathBuf>) -> Result<Self> {
        let directory = directory
            .or_else(|| crate::ENTWARE.then(|| PathBuf::from(ENTWARE_DATA)))
            .or_else(|| env::var_os("XDG_CONFIG_HOME").map(|p| PathBuf::from(p).join("proxywatch")))
            .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".config/proxywatch")))
            .context(message!(choose_directory))?;
        Ok(Self {
            directory,
            flash_writer: Mutex::default(),
        })
    }
    pub fn ensure_directory(&self) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)
            .context(message!(open_directory))?;
        Ok(())
    }
    pub fn has_settings(&self) -> bool {
        self.directory.join("settings.json").is_file()
    }
    pub fn load_settings(&self) -> Result<Settings> {
        let s: Settings = self
            .read("settings.json")?
            .context(message!(setup_required))?;
        s.validate()?;
        Ok(s)
    }
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        let _guard = self.lock_settings()?;
        self.write_settings(settings)
    }
    pub fn update_settings(&self, update: impl FnOnce() -> Result<Settings>) -> Result<()> {
        let _guard = self.lock_settings()?;
        self.write_settings(&update()?)
    }
    pub fn startup_settings(
        &self,
        merge: impl FnOnce(Settings) -> Result<Settings>,
    ) -> Result<Settings> {
        // A handover can hold this directory lock while waiting for systemd readiness.
        // Fail that start rather than deadlocking or replacing its verified draft.
        let directory = File::open(&self.directory).context(message!(open_directory))?;
        FileExt::try_lock_exclusive(&directory).context(message!(save_settings))?;
        let current = self.read::<Settings>("settings.json")?.unwrap_or_default();
        let settings = merge(current)?;
        self.write_settings(&settings)?;
        Ok(settings)
    }
    pub fn try_first_settings(
        &self,
        settings: &Settings,
        start: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.with_handover_settings(None, settings, start)
    }

    // Other TUI/CLI writers must see either the verified configuration or the entire original file.
    pub fn with_handover_settings(
        &self,
        previous: Option<&Settings>,
        settings: &Settings,
        start: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.validate_settings(settings)?;
        crate::geo::check_bootstrap(self, settings)?;
        let _guard = self.lock_settings()?;
        let path = self.directory.join("settings.json");
        ensure!(
            self.read::<Settings>("settings.json")?.as_ref() == previous,
            message!(handover_changed)
        );
        let backup = if previous.is_some() {
            let mut file = NamedTempFile::new_in(&self.directory)?;
            std::io::copy(&mut File::open(&path)?, file.as_file_mut())?;
            file.as_file().sync_all()?;
            Some(file)
        } else {
            None
        };
        let attempt = self.persist_settings(settings).and_then(|()| start());
        if attempt.is_err() {
            if let Some(original) = backup {
                original
                    .persist(path)
                    .map_err(|_| anyhow::anyhow!(message!(handover_settings)))?;
            } else if path.try_exists()? {
                fs::remove_file(path).context(message!(handover_settings))?;
            }
            File::open(&self.directory)?.sync_all()?;
        }
        attempt
    }

    fn lock_settings(&self) -> Result<File> {
        // Replacing settings.json changes its inode. The directory lock survives the rename.
        let directory = File::open(&self.directory).context(message!(open_directory))?;
        FileExt::lock_exclusive(&directory).context(message!(save_settings))?;
        Ok(directory)
    }
    fn write_settings(&self, settings: &Settings) -> Result<()> {
        self.validate_settings(settings)?;
        crate::geo::check_bootstrap(self, settings)?;
        self.persist_settings(settings)
    }

    fn persist_settings(&self, settings: &Settings) -> Result<()> {
        self.write("settings.json", settings)
            .map_err(|_| anyhow::anyhow!(message!(save_settings)))
    }
    pub fn read_snapshot(&self) -> Result<State> {
        let path = self.directory.join("state.sqlite3");
        if path.try_exists()? {
            let connection =
                Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            connection.busy_timeout(Duration::from_secs(5))?;
            let version: u32 =
                connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
            ensure!(version <= 1, message!(database_version));
            if version == 1 {
                let snapshot: String = connection.query_row(READ_SNAPSHOT, [], |row| row.get(0))?;
                return Ok(serde_json::from_str(&snapshot)?);
            }
        }
        Ok(self.read("state.json")?.unwrap_or_default())
    }
    pub fn load_state(&self) -> Result<State> {
        let mut connection = self.database()?;
        let transaction = connection.transaction()?;
        let snapshot: String = transaction.query_row(READ_SNAPSHOT, [], |row| row.get(0))?;
        let mut state: State = serde_json::from_str(&snapshot).context(message!(read_state))?;
        {
            let mut statement =
                transaction.prepare(include_str!("../data/sql/recent-events.sql"))?;
            let mut rows = statement.query([HISTORY_WINDOW])?;
            while let Some(row) = rows.next()? {
                let data: String = row.get(0)?;
                state
                    .history
                    .push(serde_json::from_str(&data).context(message!(read_event))?);
            }
        }
        state.history.reverse();
        state.saved_history = state.history.len();
        transaction.commit()?;
        Ok(state)
    }
    pub fn save_state(&self, state: &mut State) -> Result<()> {
        if crate::ENTWARE {
            self.save_to_flash(state)
        } else {
            Self::commit_state(&mut self.database()?, state)
        }
    }

    fn save_to_flash(&self, state: &mut State) -> Result<()> {
        // Closing the last connection checkpoints the WAL. Keep one writer
        // across saves so NORMAL syncs at checkpoints instead of every commit.
        let mut writer = self.flash_writer.lock().unwrap();
        let connection = match writer.as_mut() {
            Some(connection) => connection,
            None => {
                let connection = self.database()?;
                let mode: String =
                    connection
                        .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
                ensure!(mode == "wal", message!(open_database));
                connection.pragma_update(None, "synchronous", "NORMAL")?;
                writer.insert(connection)
            }
        };
        Self::commit_state(connection, state)
    }

    fn commit_state(connection: &mut Connection, state: &mut State) -> Result<()> {
        let transaction = connection.transaction()?;
        write_snapshot(&transaction, state)?;
        transaction.commit()?;
        let excess = state.history.len().saturating_sub(HISTORY_WINDOW);
        state.history.drain(..excess);
        state.saved_history = state.history.len();
        Ok(())
    }
    fn database(&self) -> Result<Connection> {
        let path = self.directory.join("state.sqlite3");
        match File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context(message!(create_database)),
        }
        let mut connection = Connection::open(path).context(message!(open_database))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let version = |connection: &Connection| -> rusqlite::Result<u32> {
            connection.pragma_query_value(None, "user_version", |row| row.get(0))
        };
        if version(&connection)? == 0 {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if version(&transaction)? == 0 {
                let legacy: State = self.read("state.json")?.unwrap_or_default();
                transaction.execute_batch(include_str!("../data/sql/create-schema-v1.sql"))?;
                write_snapshot(&transaction, &legacy)?;
            }
            transaction.commit()?;
        }
        ensure!(version(&connection)? == 1, message!(database_version));
        Ok(connection)
    }
    pub fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        match File::open(self.directory.join(name)) {
            Ok(f) => serde_json::from_reader(f)
                .map(Some)
                .map_err(|_| anyhow::anyhow!(message!(parse_file, name))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| message!(open_file, name)),
        }
    }
    pub fn write<T: Serialize>(&self, name: &str, data: &T) -> Result<()> {
        let mut f = NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(f.as_file_mut(), data)?;
        f.flush()?;
        f.as_file().sync_all()?;
        f.persist(self.directory.join(name))?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
    pub fn lock(&self) -> Result<File> {
        let f = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.directory.join("daemon.lock"))?;
        FileExt::try_lock_exclusive(&f).context(message!(lock_unavailable))?;
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn failed_handover_restores_the_exact_file_and_rejects_a_stale_draft() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(dir.path().to_owned()))?;
        let previous = Settings {
            subscription_url: "https://example.invalid/previous".into(),
            ..Settings::default()
        };
        let mut candidate = previous.clone();
        candidate.socks_port = None;
        let reject = || Err(anyhow::anyhow!("simulated startup failure"));
        assert!(
            paths
                .with_handover_settings(None, &candidate, reject)
                .is_err()
        );
        assert!(!paths.has_settings());
        let original = serde_json::to_vec_pretty(&previous)?;
        fs::write(dir.path().join("settings.json"), &original)?;
        assert!(
            paths
                .with_handover_settings(Some(&candidate), &candidate, || panic!(
                    "stale configuration"
                ))
                .is_err()
        );
        assert!(
            paths
                .with_handover_settings(Some(&previous), &candidate, || {
                    assert!(paths.load_settings()?.socks_port.is_none());
                    reject()
                })
                .is_err()
        );
        assert_eq!(fs::read(dir.path().join("settings.json"))?, original);
        Ok(())
    }

    #[test]
    fn upgrades_legacy_settings_with_instance_name_and_independent_reserve_interval() -> Result<()>
    {
        let mut settings: Settings = serde_json::from_value(serde_json::json!({
            "subscription_url": "https://example.invalid/sub",
            "interval_seconds": 12
        }))?;
        settings.validate()?;
        assert_eq!(settings.language, crate::i18n::Language::En);
        assert!(!settings.instance_name.trim().is_empty());
        assert!(settings.instance_description.is_empty());
        assert_eq!(settings.interval_seconds, 12);
        assert_eq!(settings.reserve_interval_seconds, 900);
        settings.instance_name = "container\nsecond header".into();
        assert!(settings.validate().is_err());
        Ok(())
    }

    #[test]
    fn migrates_history_and_pending_once_and_preserves_node_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().into()))?;
        let event = serde_json::json!({"at": 1, "kind": "outage", "from": "first", "to": null});
        paths.write(
            "state.json",
            &serde_json::json!({
                "history": [event], "pending": [event], "outage": true
            }),
        )?;
        let mut state = paths.load_state()?;
        assert_eq!(state.history.len(), 1);
        assert_eq!(state.pending.len(), 1);
        assert!(state.outage);
        state.pending.clear();
        state.nodes.insert(
            "other".into(),
            NodeHealth {
                available: Some(true),
                since: 20,
                ..Default::default()
            },
        );
        state.history.push(Event {
            at: 20,
            kind: "recovery".into(),
            ..Default::default()
        });
        paths.save_state(&mut state)?;
        paths.save_state(&mut state)?;
        paths.write("state.json", &serde_json::json!({"history": ["invalid"]}))?;
        let restored = paths.load_state()?;
        assert_eq!(
            restored
                .history
                .iter()
                .map(|event| event.at)
                .collect::<Vec<_>>(),
            [1, 20]
        );
        assert!(restored.pending.is_empty());
        assert_eq!(restored.nodes["other"].since, 20);
        let mode = fs::metadata(temp.path().join("state.sqlite3"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        Ok(())
    }

    #[test]
    fn flash_writer_preserves_legacy_state_and_keeps_readers_current() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().into()))?;
        let pending = serde_json::json!({"at": 1, "kind": "outage"});
        paths.write(
            "state.json",
            &serde_json::json!({"pending": [pending], "history": [pending]}),
        )?;
        let mut state = paths.load_state()?;
        let db = temp.path().join("state.sqlite3");
        let wal = temp.path().join("state.sqlite3-wal");
        state.updated_at = 8;
        paths.save_to_flash(&mut state)?;
        assert!(fs::metadata(&wal)?.len() > 0);
        let changes = || {
            let lock = paths.flash_writer.lock().unwrap();
            let writer = lock.as_ref().unwrap();
            let sync: u32 = writer
                .pragma_query_value(None, "synchronous", |row| row.get(0))
                .unwrap();
            assert_eq!(sync, 1);
            writer.total_changes()
        };
        let initial = changes();
        paths.save_to_flash(&mut state)?;
        assert_eq!(changes(), initial);
        state.history.push(Event {
            at: 10,
            kind: "recovery".into(),
            ..Default::default()
        });
        paths.save_to_flash(&mut state)?;
        assert_eq!(changes(), initial + 1);
        let reader = Paths::resolve(Some(temp.path().into()))?;
        assert_eq!(reader.read_snapshot()?.updated_at, 8);
        assert_eq!(reader.load_state()?.history.len(), 2);
        assert!(wal.exists());
        drop(paths);
        // A clean shutdown checkpoints the state for a single-file backup.
        let backup = tempfile::tempdir()?;
        fs::copy(db, backup.path().join("state.sqlite3"))?;
        let restored = Paths::resolve(Some(backup.path().into()))?.load_state()?;
        assert_eq!(restored.updated_at, 8);
        assert_eq!(restored.history.len(), 2);
        assert_eq!(restored.pending.len(), 1);
        Ok(())
    }

    #[test]
    fn keeps_database_history_beyond_display_window() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().into()))?;
        let mut state = paths.load_state()?;
        for at in 0..=HISTORY_WINDOW as u64 {
            state.history.push(Event {
                at,
                kind: "switch".into(),
                ..Default::default()
            });
        }
        paths.save_state(&mut state)?;
        assert_eq!(state.history.len(), HISTORY_WINDOW);
        assert_eq!(paths.load_state()?.history[0].at, 1);
        let count: usize =
            paths
                .database()?
                .query_row("SELECT count(*) FROM events", [], |row| row.get(0))?;
        assert_eq!(count, HISTORY_WINDOW + 1);
        Ok(())
    }

    #[test]
    fn failed_transaction_never_partially_advances_state_or_history() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(temp.path().into()))?;
        let mut state = paths.load_state()?;
        state.status = "changed".into();
        state.history.push(Event {
            at: u64::MAX,
            ..Default::default()
        });
        assert!(paths.save_state(&mut state).is_err());
        let restored = paths.load_state()?;
        assert!(restored.history.is_empty());
        assert!(restored.status.is_empty());
        state.history[0].at = 123;
        paths.save_state(&mut state)?;
        assert_eq!(paths.load_state()?.history.len(), 1);
        Ok(())
    }

    #[test]
    fn older_settings_choose_single_engine_and_mixed_is_opt_in() -> Result<()> {
        let mut settings: Settings =
            serde_json::from_str(r#"{"subscription_url":"https://example.invalid/sub"}"#)?;
        assert_eq!(settings.engine_mode, EngineMode::Single);
        assert_eq!(settings.ports(), [Some(10809), Some(10808), None]);
        assert!(!settings.udp);
        assert!(!settings.sniffing);
        settings.validate_for_save()?;
        let legacy: Settings = serde_json::from_str(
            r#"{"engine_mode":"per-node","subscription_url":"https://example.invalid/sub","fixed_node":"A","excluded_nodes":["B"]}"#,
        )?;
        legacy.validate_for_save()?;
        assert_eq!(legacy.engine_mode, EngineMode::Single);
        let canonical = serde_json::to_value(&legacy)?;
        assert_eq!(canonical["engine_mode"], "single");
        assert_eq!(canonical["fixed_node"], "A");
        assert_eq!(canonical["excluded_nodes"][0], "B");
        assert!(serde_json::from_str::<Settings>(r#"{"engine_mode":"unknown"}"#).is_err());
        settings.http_port = None;
        settings.socks_port = None;
        assert!(settings.validate_for_save().is_err());
        settings.mixed_port = Some(18080);
        settings.validate_for_save()?;
        settings.udp = true;
        settings.validate_for_save()?;
        settings.http_port = Some(10809);
        settings.socks_port = Some(10808);
        settings.validate_for_save()?;
        for port in [0, 10808, 10809] {
            settings.mixed_port = Some(port);
            assert!(settings.validate_for_save().is_err());
        }
        Ok(())
    }

    #[test]
    fn udp_requires_a_local_socks_or_mixed_port_even_with_authentication() -> Result<()> {
        let mut settings = Settings {
            subscription_url: "https://example.invalid/sub".into(),
            proxy_auth: Some(ProxyAuth {
                username: "fixture".into(),
                password: "example".into(),
            }),
            udp: true,
            ..Default::default()
        };
        settings.validate_for_save()?;
        settings.listen_address = "::1".parse()?;
        settings.validate_for_save()?;
        settings.socks_port = None;
        assert!(settings.validate_for_save().is_err());
        settings.mixed_port = Some(10808);
        settings.validate_for_save()?;
        for address in ["0.0.0.0", "::", "192.0.2.1"] {
            settings.listen_address = address.parse()?;
            assert!(settings.validate_for_save().is_err());
            settings.udp = false;
            settings.validate_for_save()?;
            settings.udp = true;
        }
        Ok(())
    }
}
