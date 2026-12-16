use super::{Access, views};
use crate::{api, runtime_text::message, storage::Paths};
use serde_json::{Value, json};
use std::io::Read;

const TOOLS: &[(&str, Access)] = &[
    ("status", Access::Read),
    ("nodes", Access::Read),
    ("endpoints", Access::Read),
    ("history", Access::Read),
    ("settings_get", Access::Read),
    ("check", Access::Control),
    ("paths", Access::Control),
    ("select_node", Access::Control),
    ("refresh", Access::Control),
    ("reload", Access::Control),
    ("pause", Access::Control),
    ("resume", Access::Control),
    ("settings_merge", Access::Admin),
];

pub(super) fn allowed(access: Access, name: &str) -> bool {
    TOOLS
        .iter()
        .any(|&(tool, min)| tool == name && access >= min)
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}

fn describe(name: &str, read: bool) -> Value {
    let url = json!({"type":"string","format":"uri","maxLength":8192});
    let node = json!({"type":"string","minLength":1,"maxLength":150});
    let (description, input) = match name {
        "status" => (message!(mcp_status), schema(json!({}), &[])),
        "nodes" => (message!(mcp_nodes), schema(json!({}), &[])),
        "endpoints" => (message!(mcp_endpoints), schema(json!({}), &[])),
        "history" => (
            message!(mcp_history),
            schema(
                json!({"limit":{"type":"integer","minimum":1,"maximum":500,"default":20}}),
                &[],
            ),
        ),
        "settings_get" => (message!(mcp_settings_get), schema(json!({}), &[])),
        "check" => (
            message!(mcp_check),
            schema(json!({"url":url,"node":node}), &["url", "node"]),
        ),
        "paths" => (
            message!(mcp_paths),
            schema(
                json!({"url":url,
            "bytes":{"type":"integer","minimum":1,"maximum":67108864,"default":262144},
            "repeat":{"type":"integer","minimum":1,"maximum":10,"default":1},
            "direct":{"type":"boolean","default":false}}),
                &["url"],
            ),
        ),
        "select_node" => (
            message!(mcp_select_node),
            schema(
                json!({"node":node,"persist":{"type":"boolean","default":false},
            "sessions":{"type":"string","enum":["keep","close"]}}),
                &["node"],
            ),
        ),
        "refresh" => (message!(mcp_refresh), schema(json!({}), &[])),
        "reload" => (message!(mcp_reload), schema(json!({}), &[])),
        "pause" => (message!(mcp_pause), schema(json!({}), &[])),
        "resume" => (message!(mcp_resume), schema(json!({}), &[])),
        "settings_merge" => {
            let mut fields = json!({});
            for key in views::SETTINGS {
                fields[*key] = match *key {
                    "language" => json!({"type":"string","enum":["en","ru"]}),
                    "notification_mode" => json!({"type":"string","enum":["summary","changes"]}),
                    "honor_profile_update_interval" => json!({"type":"boolean"}),
                    "freeze_backoff_seconds" => json!({"type":"array","items":{"type":"integer"}}),
                    "subscription_alerts" => schema(
                        json!({
                            "expire_days":{"type":"array","items":{"type":"integer","minimum":1,"maximum":3650}},
                            "traffic_percent":{"type":"array","items":{"type":"integer","minimum":1,"maximum":100}}
                        }),
                        &[],
                    ),
                    "connection_pacing" => {
                        json!({"type":["object","null"],"additionalProperties":false,
                        "properties":{"max_new":{"type":"integer"},"window_ms":{"type":"integer"}}})
                    }
                    "update_check_hours" => json!({"type":["integer","null"]}),
                    _ => json!({"type":"integer"}),
                };
            }
            let mut patch = schema(fields, &[]);
            patch["minProperties"] = json!(1);
            (
                message!(mcp_settings_merge),
                schema(json!({"patch":patch}), &["patch"]),
            )
        }
        _ => unreachable!(),
    };
    json!({"name":name,"description":description,"inputSchema":input,"annotations":{"readOnlyHint":read}})
}

pub(super) fn list(access: Access) -> Vec<Value> {
    TOOLS
        .iter()
        .filter(|(_, level)| *level <= access)
        .map(|&(name, level)| describe(name, level == Access::Read))
        .collect()
}

fn failure(code: &str) -> Value {
    json!({"error":code})
}

fn api_request(paths: &Paths, path: &str, body: Option<Value>) -> Result<Value, Value> {
    let response = api::client::monitor_request(paths, path, body)
        .map_err(|_| failure("monitor_unavailable"))?;
    let success = response.status().is_success();
    let data: Value = serde_json::from_reader(response.take(16 * 1024 * 1024))
        .map_err(|_| failure("invalid_response"))?;
    if data["schema_version"] != 1 {
        return Err(failure("invalid_response"));
    }
    if success {
        return Ok(data);
    }
    let code = data["error"].as_str().unwrap_or_default();
    Err(match code {
        "sessions_choice_required" => {
            json!({"error":code,"active_sessions":data["active_sessions"].as_u64(),"choices":["keep","close"]})
        }
        "restart_required" => {
            let schema = json!(crate::storage::Settings::default());
            let fields: Vec<_> = data["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|key| schema.get(*key).is_some())
                .collect();
            json!({"error":code,"fields":fields})
        }
        "invalid_settings" | "invalid_request" | "invalid_url" | "unknown_node"
        | "unknown_service" | "reload_failed" | "conflicting_pins" | "no_route" | "save_failed"
        | "node_backoff" | "route_unavailable" | "busy" | "unavailable" | "command_timeout"
        | "filtered_pin" | "empty_node_filter" => failure(code),
        _ => failure("request_failed"),
    })
}

fn resolve(paths: &Paths, node: &str, reserved: &[&str]) -> Result<String, Value> {
    if !crate::subscription::valid_node_name(node) || node.contains("://") {
        return Err(failure("invalid_arguments"));
    }
    if !node.starts_with("pw_") || node.len() != 25 {
        return Ok(node.to_string());
    }
    let catalog = api_request(paths, "/v1/nodes", None)?;
    catalog["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["name"].as_str())
        .find(|name| views::alias(name) == node && !reserved.contains(name))
        .map(str::to_owned)
        .ok_or_else(|| failure("unknown_node"))
}

// The transport and any composed tool calls share this authorization boundary.
pub(super) fn call(
    paths: &Paths,
    access: Access,
    name: &str,
    mut arguments: Value,
) -> Result<Value, Value> {
    if !allowed(access, name) {
        return Err(failure("unknown_tool"));
    }
    let invalid = || failure("invalid_arguments");
    let args = arguments.as_object().ok_or_else(invalid)?;
    let only = |keys: &[&str]| args.keys().all(|k| keys.contains(&k.as_str()));
    if matches!(name, "paths" | "check") {
        let url = arguments["url"].as_str().ok_or_else(invalid)?;
        if url.len() > 8192
            || url.chars().any(char::is_control)
            || !reqwest::Url::parse(url).is_ok_and(|u| {
                matches!(u.scheme(), "https" | "http")
                    && u.has_host()
                    && u.username().is_empty()
                    && u.password().is_none()
            })
        {
            return Err(invalid());
        }
    }
    let endpoint = match name {
        "history" if only(&["limit"]) => {
            let limit = match args.get("limit") {
                None => 20,
                Some(v) => v
                    .as_u64()
                    .filter(|n| (1..=500).contains(n))
                    .ok_or_else(invalid)?,
            };
            return views::history(paths, limit).map_err(|_| failure("history_unavailable"));
        }
        "settings_get" if args.is_empty() => {
            return views::settings(paths).map_err(|_| failure("settings_unavailable"));
        }
        "settings_merge" if only(&["patch"]) => {
            let patch = arguments["patch"]
                .as_object()
                .filter(|m| {
                    !m.is_empty() && m.keys().all(|k| views::SETTINGS.contains(&k.as_str()))
                })
                .ok_or_else(invalid)?;
            let data = serde_json::to_vec(patch).map_err(|_| invalid())?;
            crate::automation::configure(paths, data.as_slice(), true)
                .map_err(|_| failure("invalid_settings"))?;
            return Ok(json!({"saved":true,"reloaded":false}));
        }
        "check" if only(&["node", "url"]) => {
            let node = arguments["node"].as_str().ok_or_else(invalid)?;
            arguments["node"] = json!(resolve(paths, node, &["all", "active"])?);
            "/v1/check"
        }
        "paths" => {
            let request: api::paths::Request =
                serde_json::from_value(arguments.clone()).map_err(|_| invalid())?;
            if !request.valid_limits() {
                return Err(invalid());
            }
            "/v1/paths"
        }
        "select_node" if only(&["node", "persist", "sessions"]) => {
            if args.get("persist").is_some_and(|v| !v.is_boolean())
                || args
                    .get("sessions")
                    .is_some_and(|v| !matches!(v.as_str(), Some("keep" | "close")))
            {
                return Err(invalid());
            }
            let node = arguments["node"].as_str().ok_or_else(invalid)?;
            arguments["node"] = json!(resolve(paths, node, &["auto"])?);
            "/v1/route"
        }
        "status" | "nodes" | "endpoints" | "refresh" | "reload" | "pause" | "resume"
            if args.is_empty() =>
        {
            let body = (!matches!(name, "status" | "nodes" | "endpoints")).then_some(arguments);
            let source = api_request(paths, &format!("/v1/{name}"), body)?;
            return views::response(name, source).ok_or_else(|| failure("invalid_response"));
        }
        _ => return Err(invalid()),
    };
    let source = api_request(paths, endpoint, Some(arguments))?;
    views::response(name, source).ok_or_else(|| failure("invalid_response"))
}
