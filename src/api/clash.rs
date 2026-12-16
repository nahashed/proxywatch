//! A separate, opt-in dashboard listener. Never forward native responses or raw logs.
mod snapshot;
mod streams;

use super::{
    Shared,
    http::{self, Reply},
};
use crate::{
    runtime_text::message,
    storage::{Settings, State},
    subscription::Node,
};
use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request,
    body::Incoming,
    header::{self, HeaderValue},
};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use snapshot::View;
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub secret_file: String,
}

impl Config {
    pub(super) fn address(&self) -> Result<SocketAddr> {
        self.listen
            .parse::<SocketAddr>()
            .ok()
            .filter(|a| a.port() != 0)
            .context(message!(clash_address))
    }

    pub(super) fn secret(&self) -> Result<Zeroizing<String>> {
        super::read_secret(Some(&self.secret_file))
            .map_err(|_| anyhow::anyhow!(message!(clash_secret)))
    }
}

pub(super) struct Dashboard {
    auth: http::Bearer,
    view: RwLock<View>,
    sockets: Arc<Semaphore>,
    updated: tokio::sync::watch::Sender<()>,
}

impl Dashboard {
    pub fn new(config: &Config, settings: &Settings) -> Result<Self> {
        let mut view = View::default();
        view.update(settings, &State::default(), &[]);
        Ok(Self {
            auth: http::Bearer::new(&config.secret()?)?,
            view: RwLock::new(view),
            sockets: Arc::new(Semaphore::new(24)),
            updated: tokio::sync::watch::channel(()).0,
        })
    }

    pub fn update(&self, settings: &Settings, state: &State, nodes: &[Node]) {
        self.view.write().unwrap().update(settings, state, nodes);
        let _ = self.updated.send(());
    }
}

fn json(value: &Value) -> Reply {
    http::json_bytes(200, Bytes::from(value.to_string()))
}

fn error(code: u16, reason: &str) -> Reply {
    http::json_bytes(code, Bytes::from(json!({"message":reason}).to_string()))
}

fn query<'a>(query: &'a str, key: &str) -> Option<std::borrow::Cow<'a, str>> {
    let mut params = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .filter(|(k, _)| *k == key);
    let (_, raw) = params.next()?;
    if params.next().is_some() {
        return None;
    }
    percent_decode_str(raw).decode_utf8().ok()
}

pub(super) async fn respond(request: Request<Incoming>, shared: Arc<Shared>) -> Reply {
    let mut response = if request.method() == Method::OPTIONS {
        http::json_bytes(204, Bytes::new())
    } else {
        handle(request, shared).await
    };
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, PUT, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Cache-Control, Pragma"),
    );
    headers.insert(
        "access-control-allow-private-network",
        HeaderValue::from_static("true"),
    );
    response
}

async fn handle(request: Request<Incoming>, shared: Arc<Shared>) -> Reply {
    let Some(dashboard) = &shared.dashboard else {
        return error(503, "unavailable");
    };
    let uri = request.uri();
    let path = uri.path();
    let args = uri.query().unwrap_or_default();
    let stream = streams::Feed::parse(path);
    let upgrade = request.headers().contains_key(header::UPGRADE);
    let authenticated =
        if upgrade && stream.is_some() && !request.headers().contains_key(header::AUTHORIZATION) {
            query(args, "token").is_some_and(|token| dashboard.auth.matches(&token))
        } else {
            dashboard.auth.accepts(&request)
        };
    if !authenticated {
        return error(401, "unauthorized");
    }
    if request.method() == Method::GET
        && let Some(feed) = stream
    {
        return streams::serve(feed, request, shared);
    }
    if upgrade {
        return error(400, "invalid_upgrade");
    }
    let item = path
        .strip_prefix("/proxies/")
        .or_else(|| path.strip_prefix("/group/"));
    if let Some(item) = item {
        let is_group = path.starts_with("/group/");
        let delay = item.strip_suffix("/delay");
        let Ok(alias) = percent_decode_str(delay.unwrap_or(item)).decode_utf8() else {
            return error(400, "invalid_name");
        };
        if delay.is_some() && request.method() == Method::GET {
            return measure(&shared, dashboard, &alias, is_group, args).await;
        }
        if delay.is_none() && !is_group && request.method() == Method::PUT {
            let group = alias.into_owned();
            return select(&shared, dashboard, &group, request).await;
        }
        if request.method() == Method::GET {
            let view = dashboard.view.read().unwrap();
            if let Some(entry) = view.proxies.get(alias.as_ref())
                && (!is_group || entry.get("all").is_some())
            {
                return json(entry);
            }
        }
        return error(404, "not_found");
    }
    if request.method() != Method::GET {
        return error(405, "read_only");
    }
    let view = dashboard.view.read().unwrap();
    match path {
        "/" => json(&json!({"hello":"Proxywatch"})),
        "/version" => json(
            &json!({"meta":true,"version":concat!("v",env!("CARGO_PKG_VERSION")),"name":"Proxywatch"}),
        ),
        "/configs" => json(&view.configs),
        "/proxies" => json(&json!({"proxies":view.proxies})),
        "/group" => json(
            &json!({"proxies":view.groups.iter().map(|name| &view.proxies[name]).collect::<Vec<_>>()}),
        ),
        "/providers/proxies" => json(&view.providers),
        "/providers/proxies/Proxywatch" => json(&view.providers["providers"]["Proxywatch"]),
        "/providers/rules" => json(&json!({"providers":{}})),
        "/rules" => json(&json!({"rules":view.rules})),
        _ => error(404, "not_found"),
    }
}

async fn select(
    shared: &Shared,
    dashboard: &Dashboard,
    group: &str,
    request: Request<Incoming>,
) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Selection {
        name: String,
    }
    let bytes = match timeout(
        Duration::from_secs(5),
        Limited::new(request.into_body(), 4096).collect(),
    )
    .await
    {
        Ok(Ok(data)) => data.to_bytes(),
        Ok(Err(_)) => return error(413, "body_too_large"),
        Err(_) => return error(408, "request_timeout"),
    };
    let Ok(choice) = serde_json::from_slice::<Selection>(&bytes) else {
        return error(400, "invalid_selection");
    };
    let (route, body) = {
        let view = dashboard.view.read().unwrap();
        let Some(path) = view.routes.get(group) else {
            return error(404, "unknown_selector");
        };
        let Some(name) = view.names.get(&choice.name) else {
            return error(400, "unknown_node");
        };
        if !view.proxies[group]["all"]
            .as_array()
            .is_some_and(|members| members.iter().any(|n| n == &choice.name))
        {
            return error(409, "selection_rejected");
        }
        (
            path.clone(),
            json!({"node":name,"sessions":"keep","persist":false}),
        )
    };
    let mut updates = dashboard.updated.subscribe();
    match http::dispatch(shared, route.clone(), body, Duration::from_secs(60)).await {
        Ok((200..=299, _)) => {
            // The native command acknowledges a pin before the monitor has rescanned.
            // Both panels immediately fetch /proxies after a successful PUT.
            let active = async {
                while updates.changed().await.is_ok() {
                    let view = dashboard.view.read().unwrap();
                    if view.routes.get(group) == Some(&route)
                        && view.pins.get(group) == Some(&choice.name)
                        && view
                            .proxies
                            .get(group)
                            .is_some_and(|g| g["now"] == choice.name)
                    {
                        return true;
                    }
                }
                false
            };
            if matches!(timeout(Duration::from_secs(8), active).await, Ok(true)) {
                http::json_bytes(204, Bytes::new())
            } else {
                error(504, "selection_pending")
            }
        }
        Ok((code, _)) => error(code, "selection_rejected"),
        Err((code, reason)) => error(code, reason),
    }
}

async fn measure(
    shared: &Shared,
    dashboard: &Dashboard,
    alias: &str,
    group: bool,
    args: &str,
) -> Reply {
    let limit = query(args, "timeout")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(5000)
        .clamp(1, 60000);
    let body = {
        let view = dashboard.view.read().unwrap();
        let Some(item) = view.proxies.get(alias) else {
            return error(404, "not_found");
        };
        let route = view.routes.get(alias);
        let mut names = Vec::new();
        if group && route.is_some() {
            for member in item["all"].as_array().into_iter().flatten() {
                if let Some(name) = member.as_str().and_then(|k| view.names.get(k)) {
                    names.push(name);
                }
            }
        } else {
            if group && !view.groups.iter().any(|g| g == alias) {
                return error(404, "not_found");
            }
            let mut member = item["now"].as_str().unwrap_or(alias);
            if member == "Main" {
                member = view.proxies["Main"]["now"].as_str().unwrap_or_default();
            }
            let Some(name) = view.names.get(member) else {
                return error(404, "not_found");
            };
            names.push(name);
        }
        let url = query(args, "url")
            .filter(|url| !url.is_empty())
            .unwrap_or((&view.check_url).into());
        json!({"nodes":names,"route":route,"url":url})
    };
    let results = match http::dispatch(
        shared,
        "/clash/check".into(),
        body,
        Duration::from_millis(limit),
    )
    .await
    {
        Ok((200, body)) => body,
        Ok((code, _)) => return error(code, "delay_unavailable"),
        Err((code, reason)) => return error(code, reason),
    };
    let view = dashboard.view.read().unwrap();
    let mut output = json!({});
    for result in results["results"].as_array().into_iter().flatten() {
        let delay = result["latency_ms"].as_u64().map_or(0, |d| d.max(1));
        if !group {
            return if delay == 0 {
                error(504, "probe_failed")
            } else {
                json(&json!({"delay":delay}))
            };
        }
        if let Some(name) = result["node"].as_str().and_then(|n| view.aliases.get(n)) {
            output[name] = json!(delay);
        }
    }
    json(&output)
}
