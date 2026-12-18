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
        firewall::cleanup(paths.directory())
            .map_err(|_| anyhow::anyhow!(message!(intercept_cleanup)))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = paths;
    Ok(())
}

#[cfg(target_os = "linux")]
pub use guard::Guard;
