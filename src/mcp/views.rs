// Return allowlisted values, never raw API replies, settings or event records.
// A provider can put an address or credential even in a node's display name.
use crate::{
    api::paths::Report,
    storage::{Event, Paths},
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

pub(super) fn alias(name: &str) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::digest::{SHA256, digest};
    let hash = digest(&SHA256, name.as_bytes());
    format!("pw_{}", URL_SAFE_NO_PAD.encode(&hash.as_ref()[..16]))
}

fn node(name: &Value) -> Option<String> {
    name.as_str().map(alias)
}

fn fields(source: &Value, names: &[&str]) -> Value {
    let mut result = json!({});
    for &name in names {
        let v = &source[name];
        if v.is_number() || v.is_boolean() || v.is_null() {
            result[name] = v.clone();
        }
    }
    result
}

fn rows(value: &Value, f: impl Fn(&Value) -> Value) -> Value {
    Value::Array(value.as_array().into_iter().flatten().map(f).collect())
}

fn stage(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|s| matches!(*s, "address" | "handshake" | "volume" | "target"))
}

pub(super) fn response(name: &str, source: Value) -> Option<Value> {
    match name {
        "status" => {
            let mut v = fields(
                &source,
                &[
                    "schema_version",
                    "configured",
                    "paused",
                    "internet",
                    "main_direct",
                    "updated_at",
                    "active_is_preferred",
                    "nodes_total",
                    "nodes_available",
                    "pending_notifications",
                ],
            );
            v["status"] = json!(source["status"].as_str().filter(|s| matches!(
                *s,
                "unknown" | "starting" | "healthy" | "degraded" | "outage" | "stopped"
            )));
            v["active"] = json!(node(&source["active"]));
            v["preferred"] = json!(node(&source["preferred"]));
            v["services"] = rows(&source["services"], |s| {
                fields(
                    s,
                    &[
                        "index",
                        "available",
                        "direct",
                        "direct_bypass",
                        "checked_at",
                    ],
                )
            });
            if source["subscription"].is_object() {
                v["subscription"] = fields(
                    &source["subscription"],
                    &["expire_at", "refill_at", "total_bytes", "used_bytes"],
                );
            }
            Some(v)
        }
        "nodes" => Some(json!({"nodes":rows(&source["nodes"], |n| {
            let mut v = fields(n,&["index","available","latency_ms","retry_at","active_sessions","upload_bytes","download_bytes"]);
            v["failure_stage"]=json!(stage(&n["failure_stage"]));
            v["name"]=json!(node(&n["name"]));
            v
        })})),
        "endpoints" => Some(json!({"endpoints":rows(&source["endpoints"], |e| {
            let mut v = fields(e,&["port","auth_required","temporary","until"]);
            v["protocol"]=json!(e["protocol"].as_str().filter(|s| matches!(*s,"http"|"socks5"|"mixed")));
            v["address"]=json!(e["address"].as_str().and_then(|a| a.parse::<std::net::IpAddr>().ok()));
            v
        })})),
        "check" => Some(json!({"results":rows(&source["results"], |r| {
            let mut v = fields(r,&["available","latency_ms"]);
            v["node"]=json!(node(&r["node"]));
            v
        })})),
        "paths" => Some(json!(serde_json::from_value::<Report>(source).ok()?)),
        "reload" if source["reloaded"] == true => Some(json!({"reloaded":true})),
        "select_node" | "refresh" | "pause" | "resume" if source["accepted"] == true => {
            Some(json!({"accepted":true}))
        }
        _ => None,
    }
}

// Do not use Paths::load_state here. It may initialize or migrate the database.
pub(super) fn history(paths: &Paths, limit: u64) -> anyhow::Result<Value> {
    let db = paths.directory().join("state.sqlite3");
    if !db.try_exists()? {
        return Ok(json!({"events":[]}));
    }
    let db = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = db.prepare(include_str!("../../data/sql/recent-events.sql"))?;
    let mut query = stmt.query([limit])?;
    let mut history = Vec::new();
    while let Some(row) = query.next()? {
        let event: Event = serde_json::from_str(&row.get::<_, String>(0)?)?;
        if !matches!(
            event.kind.as_str(),
            "snapshot"
                | "switch"
                | "failback"
                | "outage"
                | "recovery"
                | "internet.down"
                | "internet.up"
                | "route.direct"
                | "route.proxy"
                | "route.blocked"
                | "nodes"
                | "service_route"
                | "subscription_updated"
                | "subscription_expiring"
                | "subscription_quota"
                | "subscription_rejected"
                | "subscription_notice"
                | "update_available"
        ) {
            continue;
        }
        history.push(json!({"at":event.at,"kind":event.kind,"from":event.from.as_deref().map(alias),"to":event.to.as_deref().map(alias),"available":event.available,"total":event.total,"direct":event.main_direct || event.service_direct,"direct_bypass":event.service_direct_bypass}));
    }
    Ok(json!({"events":history}))
}

pub(super) const SETTINGS: &[&str] = &[
    "language",
    "interval_seconds",
    "reserve_interval_seconds",
    "timeout_seconds",
    "failure_threshold",
    "refresh_seconds",
    "honor_profile_update_interval",
    "drain_seconds",
    "freeze_backoff_seconds",
    "notification_interval_seconds",
    "notification_mode",
    "subscription_alerts",
    "connection_pacing",
    "update_check_hours",
];

pub(super) fn settings(paths: &Paths) -> anyhow::Result<Value> {
    let saved = paths.load_settings()?;
    let source = serde_json::to_value(&saved)?;
    let mut value = json!({});
    for &key in SETTINGS {
        value[key] = source[key].clone();
    }
    value["http_port"] = json!(saved.http_port);
    value["socks_port"] = json!(saved.socks_port);
    value["mixed_port"] = json!(saved.mixed_port);
    value["proxy_auth_required"] = json!(saved.proxy_auth.is_some());
    value["fixed_node"] = json!(saved.fixed_node.as_deref().map(alias));
    value["manual_node_count"] = json!(saved.manual_links.len());
    value["service_count"] = json!(saved.services.len());
    value["has_subscription"] = json!(!saved.subscription_url.is_empty());
    Ok(value)
}
