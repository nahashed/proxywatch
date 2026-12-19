use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

use crate::cli_text::text;
use crate::storage::{Paths, Settings};

fn read_json(mut input: impl Read, error: &'static str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    input.read_to_end(&mut bytes).map_err(|_| anyhow!(error))?;
    ensure!(
        bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
        text().expected_object
    );
    Ok(bytes)
}

// Serde diagnostics can contain the input value, including credentials.
fn invalid(_: serde_json::Error) -> anyhow::Error {
    anyhow!(text().invalid_settings)
}

fn parse_patch(bytes: &[u8]) -> Result<Value> {
    // Mapping rejects duplicate keys recursively. Accept JSON syntax only.
    let object: serde_yaml_ng::Mapping = serde_json::from_slice(bytes).map_err(invalid)?;
    serde_json::to_value(object).map_err(invalid)
}

fn merged(settings: Settings, patch: Value) -> Result<Settings> {
    let mut current = serde_json::to_value(settings).map_err(invalid)?;
    apply_patch(&mut current, patch);
    serde_json::from_value(current).map_err(invalid)
}

pub fn configure(paths: &Paths, input: impl Read, merge: bool) -> Result<()> {
    let bytes = read_json(input, text().read_input)?;
    if merge {
        let patch = parse_patch(&bytes)?;
        paths.update_settings(|| merged(paths.load_settings()?, patch))
    } else {
        let settings: Settings = serde_json::from_slice(&bytes).map_err(invalid)?;
        paths.save_settings(&settings)
    }
}

pub fn settings_from(paths: &Paths, source: &Path) -> Result<Settings> {
    // Only accept regular files. A FIFO without a writer must not block startup.
    let error = text().read_settings_file;
    let input = File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(source)
        .map_err(|_| anyhow!(error))?;
    ensure!(input.metadata().is_ok_and(|meta| meta.is_file()), error);
    let patch = parse_patch(&read_json(input, error)?)?;
    paths.startup_settings(|current| merged(current, patch))
}

fn apply_patch(current: &mut Value, patch: Value) {
    match (current, patch) {
        (Value::Object(current), Value::Object(patch)) => {
            for (key, value) in patch {
                apply_patch(current.entry(key).or_insert(Value::Null), value);
            }
        }
        (current, value) => *current = value,
    }
}

// Probes refresh the in-memory API without forcing a new disk snapshot.
// If the API is disabled or unavailable, keep the timestamped saved result.
pub(crate) fn refresh_checks(paths: &Paths, state: &mut crate::storage::State) {
    #[derive(serde::Deserialize)]
    struct Snapshot {
        intercept: Gateway,
    }
    #[derive(serde::Deserialize)]
    struct Gateway {
        #[serde(flatten)]
        status: crate::intercept::Status,
        checks: Option<crate::intercept::Checks>,
    }
    if state.intercept != crate::intercept::Status::Disabled
        && let Ok(response) = crate::api::client::monitor_request(paths, "/v1/status", None)
        && response.status().is_success()
        && let Ok(snapshot) =
            serde_json::from_reader::<_, Snapshot>(response.take(16 * 1024 * 1024))
    {
        state.intercept = snapshot.intercept.status;
        state.intercept_checks = snapshot.intercept.checks;
    }
}

pub fn status(paths: &Paths, output: Option<impl Write>) -> Result<bool> {
    let mut state = paths
        .read_snapshot()
        .map_err(|_| anyhow!(text().read_state))?;
    let running = crate::stop::running(paths).map_err(|_| anyhow!(text().read_state))?;
    if let Some(mut output) = output {
        if running {
            refresh_checks(paths, &mut state);
        }
        let mut summary = summary(&state, paths.has_settings(), running);
        if let Some(geo) = &state.geo_update {
            summary["geo_update"] = json!({"checked_at":geo.checked_at,"success":geo.success,"restart_required":geo.restart_required});
        }
        serde_json::to_writer(&mut output, &summary).map_err(|_| anyhow!(text().write_status))?;
        writeln!(output).map_err(|_| anyhow!(text().write_status))?;
    }
    Ok(matches!(
        crate::stop::snapshot_status(&state.status, running),
        "healthy" | "degraded"
    ))
}

pub(crate) fn intercept_summary(
    status: crate::intercept::Status,
    checks: Option<crate::intercept::Checks>,
) -> Value {
    let mut intercept = json!(status);
    if let Some(checks) = checks {
        intercept["checks"] = json!(checks);
    }
    intercept
}

pub fn summary(state: &crate::storage::State, configured: bool, running: bool) -> Value {
    let status = crate::stop::snapshot_status(&state.status, running);
    let intercept = intercept_summary(
        state.intercept.snapshot(running),
        if running {
            state.intercept_checks
        } else {
            None
        },
    );
    // Subscription labels, diagnostic URLs and queued messages may contain credentials.
    json!({
        "schema_version": 1,
        "configured": configured,
        "paused": state.paused,
        "telegram_control": if running { state.telegram_control } else { crate::storage::TelegramControl::Disabled },
        "intercept":intercept,
        "main_direct": running && state.main_direct,
        "internet": state.internet,
        "status": status,
        "updated_at": state.updated_at,
        "active_is_preferred": state.active.as_ref().zip(state.preferred.as_ref()).map(|(active, preferred)| active == preferred),
        "services": state.services.values().enumerate().map(|(index, service)| json!({
            "index": index + 1, "available": service.available, "direct": service.direct,
            "direct_bypass": service.direct_bypass, "checked_at": service.checked_at
        })).collect::<Vec<_>>(),
        "active_sessions": state.nodes.keys().chain(state.active_sessions.keys()).collect::<std::collections::BTreeSet<_>>().into_iter().enumerate().map(|(index,name)|json!({"index":index+1,"count":state.active_sessions.get(name).copied().unwrap_or_default()})).collect::<Vec<_>>(),
        "failure_stage":state.nodes.values().enumerate().map(|(i,h)|json!({"index":i+1,"stage":h.failure_stage})).collect::<Vec<_>>(),
        "node_traffic": state.nodes.values().enumerate().filter_map(|(i,health)| {
            Some(json!({"index":i+1,"upload_bytes":health.upload_bytes?, "download_bytes":health.download_bytes?}))
        }).collect::<Vec<_>>(),
        "nodes_total": state.nodes.len(),
        "nodes_available": state.nodes.values().filter(|node| node.available == Some(true)).count(),
        "pending_notifications": state.pending.len() + usize::from(state.update.pending.is_some()) + state.subscription_alerts.pending.len() + state.pending_services.len() + state.webhooks.len(),
        "subscription": state.subscription.as_ref().map(|meta| json!({
            "title": meta.title, "expire_at": meta.expire_at, "used_bytes": meta.used_bytes,
            "total_bytes": meta.total_bytes, "refill_at": meta.refill_at
        })),
        "subscription_notices": state.subscription_notices,
    })
}
