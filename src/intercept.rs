#[cfg(target_os = "linux")]
mod dns_relay;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "linux")]
mod guard;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(target_os = "linux")]
mod resources;
#[cfg(target_os = "linux")]
mod tproxy;
#[cfg(target_os = "linux")]
mod window;
pub(crate) mod xray;

use crate::{
    alert_text::AlertText,
    runtime_text::message,
    storage::{Paths, Settings},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub(crate) const PORTS: [u16; 3] = [39121, 39122, 39153];

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Selected,
    All,
}

// IPv6 can be compiled out, disabled at boot, or disabled only in this
// network namespace. A missing firewall utility alone is not an opt-out.
pub(crate) fn ipv6() -> bool {
    !cfg!(target_os = "linux")
        || std::fs::read_to_string("/proc/net/if_inet6").is_ok_and(|list| {
            list.lines().any(|line| {
                line.split_ascii_whitespace().next() == Some("00000000000000000000000000000001")
            })
        })
}

fn enabled() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayOptions {
    pub concurrency: usize,
    pub queue: usize,
    pub timeout_ms: u64,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            concurrency: 64,
            queue: 192,
            timeout_ms: 1500,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeOptions {
    pub interval_ms: u64,
    pub budget_ms: u64,
    /// Deadline of the immediate second round after a failed one. Zero
    /// removes the rules on the first failure.
    pub confirm_ms: u64,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            interval_ms: 3000,
            budget_ms: 1500,
            confirm_ms: 1000,
        }
    }
}

impl Intercept {
    fn valid_limits(&self) -> bool {
        (1..=256).contains(&self.relay.concurrency)
            && self.relay.queue <= 1024
            && (100..=5000).contains(&self.relay.timeout_ms)
            && (1000..=10000).contains(&self.probe.interval_ms)
            && (100..=5000).contains(&self.probe.budget_ms)
            && (self.probe.confirm_ms == 0 || (100..=5000).contains(&self.probe.confirm_ms))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intercept {
    pub interface: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv4_only: bool,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "enabled")]
    pub udp: bool,
    pub dns: Option<IpAddr>,
    pub min_available_mib: Option<u64>,
    #[serde(default)]
    pub relay: RelayOptions,
    #[serde(default)]
    pub probe: ProbeOptions,
}

impl Intercept {
    fn valid_sources(&self) -> bool {
        !self.ipv4_only
            || (!self.sources.is_empty()
                && self.sources.iter().all(|source| {
                    source
                        .strip_suffix("/32")
                        .unwrap_or(source)
                        .parse::<std::net::Ipv4Addr>()
                        .is_ok()
                }))
    }

    fn uses_ipv6(&self) -> bool {
        !self.ipv4_only && ipv6()
    }

    pub fn validate(&self, settings: &Settings) -> Result<()> {
        ensure!(cfg!(target_os = "linux"), message!(intercept_linux));
        ensure!(self.valid_limits(), message!(intercept_limits));
        ensure!(
            self.scope != Scope::Selected
                || settings.routing.default == crate::routing::DefaultRoute::Direct,
            message!(intercept_default)
        );
        ensure!(
            settings.tun.is_none()
                && self.valid_sources()
                && !settings.proxy_ports().any(|p| PORTS.contains(&p))
                && self
                    .dns
                    .is_none_or(|ip| !ip.is_unspecified() && !ip.is_multicast())
                && self.min_available_mib != Some(0),
            message!(intercept_config)
        );
        Ok(())
    }

    pub fn preflight(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        firewall::validate(self).map_err(|_| anyhow::anyhow!(message!(intercept_permissions)))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Status {
    #[default]
    Disabled,
    Active,
    Suspended {
        reason: Reason,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Xray,
    Memory,
    Firewall,
    TproxyUnavailable,
    Dns,
    Request,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallFamily {
    Ipv4,
    Ipv6,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallRule {
    DnsRedirect,
    LoopbackGuard,
    ProbeChain,
    ProbeJump,
    ProbeTarget,
    ManagementTls,
    PolicyRule,
    LocalRoute,
    LanJump,
    SourceChain,
    SourceRule,
    InterceptChain,
    Bypass,
    TproxyTarget,
    Inspection,
    MarkConflict,
    Ownership,
}

// This record is forwarded to webhooks. Never include command input or raw stderr.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FirewallCommand {
    #[serde(rename = "iptables")]
    Iptables,
    #[serde(rename = "ip6tables")]
    Ip6tables,
    #[serde(rename = "iptables-restore")]
    IptablesRestore,
    #[serde(rename = "ip6tables-restore")]
    Ip6tablesRestore,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallTable {
    Mangle,
    Nat,
    Raw,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallError {
    XtablesLock,
    ResourceBusy,
    PermissionDenied,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallOperation {
    List,
    Check,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirewallFailure {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<FirewallOperation>,
    pub command: FirewallCommand,
    pub table: FirewallTable,
    pub exit_code: Option<i32>,
    pub error: FirewallError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupFailure {
    pub trigger: Reason,
    #[serde(flatten)]
    pub failure: FirewallFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirewallIssue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup_failure: Option<CleanupFailure>,
    pub family: FirewallFamily,
    pub rule: FirewallRule,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_failure: Option<FirewallFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_failure: Option<FirewallFailure>,
}

impl FirewallIssue {
    pub fn label(self, words: &AlertText) -> String {
        let reason = match self.rule {
            FirewallRule::DnsRedirect => words.firewall_dns_redirect,
            FirewallRule::LoopbackGuard => words.firewall_loopback_guard,
            FirewallRule::ProbeChain => words.firewall_probe_chain,
            FirewallRule::ProbeJump => words.firewall_probe_jump,
            FirewallRule::ProbeTarget => words.firewall_probe_target,
            FirewallRule::ManagementTls => words.firewall_management_tls,
            FirewallRule::PolicyRule => words.firewall_policy_rule,
            FirewallRule::LocalRoute => words.firewall_local_route,
            FirewallRule::LanJump => words.firewall_lan_jump,
            FirewallRule::SourceChain => words.firewall_source_chain,
            FirewallRule::SourceRule => words.firewall_source_rule,
            FirewallRule::InterceptChain => words.firewall_intercept_chain,
            FirewallRule::Bypass => words.firewall_bypass,
            FirewallRule::TproxyTarget => words.firewall_tproxy_target,
            FirewallRule::Inspection => words.firewall_inspection,
            FirewallRule::MarkConflict => words.firewall_mark_conflict,
            FirewallRule::Ownership => words.firewall_ownership,
        };
        match self.family {
            FirewallFamily::Ipv4 => format!("IPv4 · {reason}"),
            FirewallFamily::Ipv6 => format!("IPv6 · {reason}"),
            FirewallFamily::Unknown => reason.to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Ok,
    Failed,
    Timeout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Measurement {
    result: Outcome,
    elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum UdpStage {
    Bind,
    Connect,
    Question,
    Send,
    Receive,
    Answer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct UdpFailure {
    stage: UdpStage,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    errno: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_bytes: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rcode: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_match: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct UdpDiagnostics {
    retries: u64,
    ignored_ids: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_failure: Option<UdpFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<UdpFailure>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ControlStats {
    received: u64,
    completed: u64,
    overflows: u64,
    timeouts: u64,
    errors: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct TransportStats {
    received: u64,
    completed: u64,
    overflows: u64,
    queue_timeouts: u64,
    timeouts: u64,
    errors: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct QueryStats {
    received: u64,
    completed: u64,
}

// Client requests by delivery and, for UDP only, by question type. A TCP
// session is counted once and its stream is never parsed. No names or peers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct RelayTraffic {
    udp4: TransportStats,
    udp6: TransportStats,
    tcp6: TransportStats,
    a: QueryStats,
    aaaa: QueryStats,
    https: QueryStats,
    other: QueryStats,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayStats {
    pub active: usize,
    pub queued: usize,
    pub peak_active: usize,
    pub peak_queued: usize,
    pub completed: u64,
    pub overflows: u64,
    pub timeouts: u64,
    pub errors: u64,
    pub servfail: u64,
    #[serde(default)]
    pub(crate) control: ControlStats,
    #[serde(default)]
    pub(crate) traffic: RelayTraffic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Spread {
    p50: u64,
    p95: u64,
    max: u64,
}

// Stage durations over the most recent rounds, including failed ones.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct Window {
    rounds: u32,
    failed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns: Option<Spread>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns_tcp: Option<Spread>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http: Option<Spread>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct ResourceChange {
    elapsed_ms: u64,
    xray_cpu_ticks: u64,
    conntrack_insert_failed: u64,
    conntrack_drop: u64,
}

// Cumulative host counters sampled after a round. `change` covers the time
// since the previous sample, so it includes the round it is attached to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct Resources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    available_kib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xray_cpu_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conntrack_insert_failed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conntrack_drop: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change: Option<ResourceChange>,
}

// The latest failed round that the immediate second round did not confirm.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Unconfirmed {
    count: u64,
    at: u64,
    reason: Reason,
    dns: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns_tcp: Option<Measurement>,
    http: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resources: Option<Resources>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Checks {
    pub checked_at: u64,
    budget_ms: u64,
    consecutive_failures: u32,
    dns: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns_udp: Option<UdpDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns_tcp: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<RelayStats>,
    http: Option<Measurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unconfirmed: Option<Unconfirmed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    window: Option<Window>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resources: Option<Resources>,
}

impl Checks {
    pub fn lines(self, words: &AlertText) -> Vec<String> {
        let stage = |label: &str, measurement: Option<Measurement>| {
            let Some(m) = measurement else {
                return format!("{label} · {}", words.check_skipped);
            };
            let outcome = match m.result {
                Outcome::Ok => words.check_passed,
                Outcome::Failed => words.check_failed,
                Outcome::Timeout => words.check_timeout,
            };
            format!(
                "{label} · {outcome} · {} {}",
                m.elapsed_ms, words.milliseconds
            )
        };
        let mut lines = vec![stage("DNS", self.dns)];
        if let Some(d) = self.dns_udp {
            lines.push(format!(
                "DNS UDP · {} {} · {} {}",
                words.udp_retries, d.retries, words.udp_ignored_ids, d.ignored_ids
            ));
            for (label, failure) in [
                (words.udp_first_failure, d.first_failure),
                (words.check_failed, d.failure),
            ] {
                let Some(f) = failure else { continue };
                let mut details = vec![format!(
                    "DNS UDP · {label} · {:?} · {} {}",
                    f.stage, f.elapsed_ms, words.milliseconds
                )];
                if let Some(errno) = f.errno {
                    details.push(format!("errno={errno}"));
                }
                if let Some(len) = f.response_bytes {
                    details.push(format!("len={len}"));
                }
                if let Some(rcode) = f.rcode {
                    details.push(format!("RCODE={rcode}"));
                }
                if let Some(matched) = f.id_match {
                    details.push(format!("id_match={matched}"));
                }
                lines.push(details.join(" · "));
            }
        }
        if self.dns_tcp.is_some() {
            lines.push(stage("DNS TCP", self.dns_tcp));
        }
        lines.extend([
            stage("HTTP", self.http),
            format!(
                "{}: {} · {}: {} {}",
                words.check_failures,
                self.consecutive_failures,
                words.check_budget,
                self.budget_ms,
                words.milliseconds
            ),
        ]);
        if let Some(r) = self.relay {
            lines.push(format!(
                "DNS · {} {} · {} {} · {} {}",
                words.relay_active,
                r.active,
                words.relay_queue,
                r.queued,
                words.relay_overflows,
                r.overflows
            ));
            lines.push(format!(
                "DNS · {} {} · {} {} · SERVFAIL {}",
                words.relay_timeouts, r.timeouts, words.relay_errors, r.errors, r.servfail
            ));
            let c = r.control;
            lines.push(format!(
                "DNS · {} · {} {} · {} {} · {} {} · {} {} · {} {}",
                words.relay_control,
                words.relay_received,
                c.received,
                words.relay_completed,
                c.completed,
                words.relay_overflows,
                c.overflows,
                words.relay_timeouts,
                c.timeouts,
                words.relay_errors,
                c.errors,
            ));
        }
        lines
    }
}

impl Status {
    pub fn snapshot(self, running: bool) -> Self {
        if running { self } else { Self::Disabled }
    }

    pub fn label(self, text: &AlertText) -> &'static str {
        match self {
            Self::Disabled => text.intercept_disabled,
            Self::Active => text.intercept_active,
            Self::Suspended {
                reason: Reason::Xray,
            } => text.intercept_xray,
            Self::Suspended {
                reason: Reason::Memory,
            } => text.intercept_memory,
            Self::Suspended {
                reason: Reason::Firewall,
            } => text.intercept_firewall,
            Self::Suspended {
                reason: Reason::TproxyUnavailable,
            } => text.intercept_tproxy_unavailable,
            Self::Suspended {
                reason: Reason::Dns,
            } => text.intercept_dns,
            Self::Suspended {
                reason: Reason::Request,
            } => text.intercept_request,
        }
    }
}

pub fn cleanup(paths: &Paths) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // An asynchronous supervisor hook may run after the next daemon starts.
        if crate::stop::running(paths)? {
            return Ok(());
        }
        let _lock = paths.lock()?;
        let directory = firewall::reset(paths.directory(), false)
            .map_err(|_| anyhow::anyhow!(message!(intercept_cleanup)))?;
        if crate::ENTWARE {
            crate::entware_ram::remove_stale(&directory)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = paths;
    Ok(())
}

#[cfg(target_os = "linux")]
pub use guard::Guard;

#[cfg(target_os = "linux")]
pub(crate) use firewall::volatile_directory;
#[cfg(target_os = "linux")]
pub(crate) use guard::memory_ok;
