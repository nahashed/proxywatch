#[cfg(target_os = "linux")]
mod dns_relay;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "linux")]
mod guard;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(target_os = "linux")]
mod tproxy;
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intercept {
    pub interface: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "enabled")]
    pub udp: bool,
    pub dns: Option<IpAddr>,
    pub min_available_mib: Option<u64>,
}

impl Intercept {
    pub fn validate(&self, settings: &Settings) -> Result<()> {
        ensure!(cfg!(target_os = "linux"), message!(intercept_linux));
        ensure!(
            self.scope != Scope::Selected
                || settings.routing.default == crate::routing::DefaultRoute::Direct,
            message!(intercept_default)
        );
        ensure!(
            settings.tun.is_none()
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirewallIssue {
    pub family: FirewallFamily,
    pub rule: FirewallRule,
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
pub struct Checks {
    pub checked_at: u64,
    budget_ms: u64,
    consecutive_failures: u32,
    dns: Option<Measurement>,
    http: Option<Measurement>,
}

impl Checks {
    pub fn lines(self, words: &AlertText) -> [String; 3] {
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
        [
            stage("DNS", self.dns),
            stage("HTTP", self.http),
            format!(
                "{}: {} · {}: {} {}",
                words.check_failures,
                self.consecutive_failures,
                words.check_budget,
                self.budget_ms,
                words.milliseconds
            ),
        ]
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
        firewall::reset(paths.directory(), false)
            .map_err(|_| anyhow::anyhow!(message!(intercept_cleanup)))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = paths;
    Ok(())
}

#[cfg(target_os = "linux")]
pub use guard::Guard;
