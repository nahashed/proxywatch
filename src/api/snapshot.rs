use crate::{
    storage::{FailureStage, State},
    subscription::{Node, SkippedNode},
};
use bytes::Bytes;
use serde_json::json;
use std::{collections::BTreeMap, fmt::Write};

#[derive(Default)]
pub(super) struct Snapshot {
    pub status: Bytes,
    pub gateway: super::Gateway,
    pub nodes: Bytes,
    pub metrics: Bytes,
    pub endpoints: Option<Bytes>,
    active: Option<String>,
    switches: u64,
}

fn safe_label(text: &str) -> Option<&str> {
    (!text.contains("://") && !text.contains('?') && !text.chars().any(char::is_control))
        .then_some(text)
}

impl Snapshot {
    pub fn initial(configured: bool) -> Self {
        let mut snapshot = Self::default();
        snapshot.update(
            &State {
                status: "starting".into(),
                ..Default::default()
            },
            &[],
            configured,
            true,
        );
        snapshot
    }

    pub fn update(&mut self, state: &State, nodes: &[Node], configured: bool, metrics: bool) {
        self.endpoints = (!state.endpoints.is_empty()).then(|| {
            let endpoints: Vec<_> = state
                .endpoints
                .iter()
                .filter_map(|endpoint| {
                    let protocol = endpoint["protocol"]
                        .as_str()
                        .filter(|s| matches!(*s, "http" | "mixed" | "socks5"))?;
                    let address = endpoint["address"]
                        .as_str()?
                        .parse::<std::net::IpAddr>()
                        .ok()?;
                    let port = u16::try_from(endpoint["port"].as_u64()?).ok()?;
                    Some(json!({"protocol":protocol,"address":address,"port":port,
                    "auth_required":endpoint["auth_required"].as_bool()?,
                    "temporary":endpoint["temporary"].as_bool().unwrap_or(false),
                    "until":endpoint["until"].as_u64()}))
                })
                .collect();
            Bytes::from(json!({"schema_version":1,"endpoints":endpoints}).to_string())
        });
        let mut status = crate::automation::summary(state, configured, true);
        status["active"] = json!(state.active.as_deref().and_then(safe_label));
        status["preferred"] = json!(state.preferred.as_deref().and_then(safe_label));
        status["paused"] = json!(state.paused);
        if let Some(notices) = status["subscription_notices"].as_array_mut() {
            notices.retain(|text| text.as_str().and_then(safe_label).is_some());
        }
        if let Some(subscription) = status["subscription"].as_object_mut()
            && subscription
                .get("title")
                .and_then(|text| text.as_str())
                .and_then(safe_label)
                .is_none()
        {
            subscription.remove("title");
        }
        self.status = Bytes::from(status.to_string());
        self.gateway = (state.intercept, state.intercept_checks);
        let mut catalog: BTreeMap<_, _> = nodes
            .iter()
            .map(|node| (node.name.as_str(), crate::single::tag(node)))
            .collect();
        for name in state.nodes.keys() {
            catalog.entry(name.as_str()).or_default();
        }
        let list: Vec<_> = catalog
            .into_iter()
            .enumerate()
            .map(|(i, (name, tag))| {
                let health = state.nodes.get(name);
                json!({
                    "index": i+1,
                    "name": safe_label(name),
                    "tag": tag,
                    "active_sessions":state.active_sessions.get(name).copied().unwrap_or_default(),
                    "retry_at":health.and_then(|h|h.retry_at),
                    "failure_stage":health.and_then(|h|h.failure_stage),
                    "available": health.and_then(|h| h.available),
                    "latency_ms": health.and_then(|h| h.latency_ms),
                    "upload_bytes": health.and_then(|h| h.upload_bytes),
                    "download_bytes": health.and_then(|h| h.download_bytes)
                })
            })
            .collect();
        let skipped: Vec<_> = state
            .skipped
            .iter()
            .filter_map(|entry| match entry {
                SkippedNode::Entry { index, reason } => {
                    Some(json!({"index":index,"reason":safe_label(&reason.en)}))
                }
                SkippedNode::Warning { index, warning } => {
                    Some(json!({"index":index,"warning":safe_label(&warning.en)}))
                }
                SkippedNode::Notice { .. } | SkippedNode::Legacy(_) => None,
            })
            .collect();
        self.nodes =
            Bytes::from(json!({"schema_version":1,"nodes":list,"skipped":skipped}).to_string());
        if metrics {
            if self.active.is_some() && state.active.is_some() && self.active != state.active {
                self.switches = self.switches.saturating_add(1);
            }
            self.active.clone_from(&state.active);
            self.metrics = render(state, self.switches);
        }
    }
}

fn render(state: &State, switches: u64) -> Bytes {
    let mut out = String::new();
    writeln!(
        out,
        "proxywatch_pacing_admitted_total {}",
        state.pacing.admitted
    )
    .unwrap();
    writeln!(
        out,
        "proxywatch_pacing_delayed_total {}",
        state.pacing.delayed
    )
    .unwrap();
    let mut indexes = BTreeMap::new();
    for (i, (name, health)) in state.nodes.iter().enumerate() {
        let index = i + 1;
        indexes.insert(name, index);
        if let Some(up) = health.available {
            writeln!(
                out,
                "proxywatch_node_up{{node=\"{index}\"}} {}",
                u8::from(up)
            )
            .unwrap();
        }
        for stage in [
            FailureStage::Address,
            FailureStage::Handshake,
            FailureStage::Volume,
            FailureStage::Target,
        ] {
            writeln!(
                out,
                "proxywatch_node_failure_stage{{node=\"{index}\",stage={}}} {}",
                json!(stage),
                u8::from(health.failure_stage == Some(stage))
            )
            .unwrap();
        }
        if let Some(ms) = health.latency_ms {
            writeln!(out, "proxywatch_node_latency_ms{{node=\"{index}\"}} {ms}").unwrap();
        }
        writeln!(
            out,
            "proxywatch_active{{node=\"{index}\"}} {}",
            u8::from(state.active.as_ref() == Some(name))
        )
        .unwrap();
        for (direction, bytes) in [
            ("upload", health.upload_bytes),
            ("download", health.download_bytes),
        ] {
            if let Some(bytes) = bytes {
                writeln!(out,"proxywatch_node_bytes_total{{node=\"{index}\",direction=\"{direction}\"}} {bytes}").unwrap();
            }
        }
    }
    for (i, service) in state.services.values().enumerate() {
        let node = service
            .active
            .as_ref()
            .and_then(|name| indexes.get(name))
            .copied()
            .unwrap_or(0);
        writeln!(
            out,
            "proxywatch_service_up{{service=\"{}\",node=\"{node}\"}} {}",
            i + 1,
            u8::from(service.available)
        )
        .unwrap();
    }
    for (i, up) in state.diagnostics.values().enumerate() {
        writeln!(
            out,
            "proxywatch_diagnostic_up{{diagnostic=\"{}\"}} {}",
            i + 1,
            u8::from(*up)
        )
        .unwrap();
    }
    if let Some(metadata) = &state.subscription {
        for (field, value) in [
            ("expire_timestamp_seconds", metadata.expire_at),
            ("used_bytes", metadata.used_bytes),
            ("total_bytes", metadata.total_bytes),
        ] {
            if let Some(n) = value {
                writeln!(out, "proxywatch_subscription_{field} {n}").unwrap();
            }
        }
    }
    writeln!(out, "proxywatch_switches_total {switches}").unwrap();
    writeln!(
        out,
        "proxywatch_notifications_pending {}",
        state.pending.len()
            + usize::from(state.update.pending.is_some())
            + state.pending_services.len()
            + state.subscription_alerts.pending.len()
            + state.webhooks.len()
    )
    .unwrap();
    writeln!(out, "proxywatch_webhooks_pending {}", state.webhooks.len()).unwrap();
    Bytes::from(out)
}
