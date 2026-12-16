use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::io::{Read, Write};

use crate::cli_text::text;
use crate::storage::{Paths, Settings};

pub fn configure(paths: &Paths, mut input: impl Read, merge: bool) -> Result<()> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    input
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!(text().read_input))?;
    ensure!(
        bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'),
        text().expected_object
    );
    // Serde diagnostics can contain the input value, including credentials.
    let invalid = |_| anyhow!(text().invalid_settings);
    if merge {
        // Mapping rejects duplicate keys recursively. The parser still accepts JSON syntax only.
        let object: serde_yaml_ng::Mapping = serde_json::from_slice(&bytes).map_err(invalid)?;
        let patch = serde_json::to_value(object).map_err(invalid)?;
        paths.update_settings(|| {
            let mut current = serde_json::to_value(paths.load_settings()?).map_err(invalid)?;
            apply_patch(&mut current, patch);
            serde_json::from_value(current).map_err(invalid)
        })
    } else {
        let settings: Settings = serde_json::from_slice(&bytes).map_err(invalid)?;
        paths.save_settings(&settings)
    }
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

pub fn status(paths: &Paths, output: Option<impl Write>) -> Result<bool> {
    let state = paths
        .read_snapshot()
        .map_err(|_| anyhow!(text().read_state))?;
    let running = crate::stop::running(paths).map_err(|_| anyhow!(text().read_state))?;
    if let Some(mut output) = output {
        let summary = summary(&state, paths.has_settings(), running);
        serde_json::to_writer(&mut output, &summary).map_err(|_| anyhow!(text().write_status))?;
        writeln!(output).map_err(|_| anyhow!(text().write_status))?;
    }
    Ok(matches!(
        crate::stop::snapshot_status(&state.status, running),
        "healthy" | "degraded"
    ))
}

pub fn summary(state: &crate::storage::State, configured: bool, running: bool) -> Value {
    let status = crate::stop::snapshot_status(&state.status, running);
    // Subscription labels, diagnostic URLs and queued messages may contain credentials.
    json!({
        "schema_version": 1,
        "configured": configured,
        "paused": state.paused,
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
        "pending_notifications": state.pending.len() + state.subscription_alerts.pending.len() + state.pending_services.len() + state.webhooks.len(),
        "subscription": state.subscription.as_ref().map(|meta| json!({
            "title": meta.title, "expire_at": meta.expire_at, "used_bytes": meta.used_bytes,
            "total_bytes": meta.total_bytes, "refill_at": meta.refill_at
        })),
        "subscription_notices": state.subscription_notices,
    })
}
