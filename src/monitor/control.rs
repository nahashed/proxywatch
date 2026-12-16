use super::{Node, Paths, Pool, Settings, State, Subscription, sessions};
use crate::{
    api::{Command, Server},
    webhooks,
};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;

pub(super) fn inventory(data: &Option<Subscription>) -> &[Node] {
    data.as_ref().map_or(&[], |d| &d.nodes)
}

// Commit queued deliveries together with the events they describe, before notifying SSE readers.
pub(super) fn checkpoint(
    paths: &Paths,
    server: &Server,
    settings: &Settings,
    state: &mut State,
    data: &Option<Subscription>,
    mut events: Vec<Value>,
) -> Result<()> {
    for entry in &state.history[state.saved_history..] {
        events.extend(webhooks::from_history(settings, entry));
    }
    for event in &events {
        state.webhooks.enqueue(settings, event);
    }
    paths.save_state(state)?;
    server.update(state, inventory(data));
    for event in events {
        server.emit(&event);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRequest {
    node: String,
    #[serde(default)]
    persist: bool,
    sessions: Option<crate::relay::Choice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckRequest {
    node: String,
    url: String,
}

struct Check {
    command: Command,
    url: String,
    remaining: VecDeque<String>,
    results: Vec<Value>,
}

#[derive(Default)]
pub(super) struct Control {
    sessions: crate::relay::Sessions,
    pause: Option<(String, Option<String>)>,
    check: Option<Check>,
    paths: Option<super::paths::Scan>,
}

pub(super) enum Action {
    Reload(Option<Command>),
    Refresh,
    Rescan,
    Services,
    None,
}

fn assign(settings: &mut Settings, service: Option<&str>, node: Option<String>) -> Option<()> {
    if let Some(name) = service {
        let route = settings
            .services
            .iter_mut()
            .find(|s| s.own_route && s.name == name)?;
        route.fixed_node = node;
    } else {
        settings.fixed_node = node;
    }
    Some(())
}

pub(super) fn valid_url(raw: &str) -> bool {
    !raw.chars().any(char::is_control)
        && reqwest::Url::parse(raw).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

fn allowed(settings: &Settings, nodes: &[Node], name: &str) -> bool {
    nodes.iter().any(|n| n.name == name) && !settings.excluded_nodes.iter().any(|n| n == name)
}

impl Control {
    pub fn new(sessions: crate::relay::Sessions) -> Self {
        Self {
            sessions,
            ..Self::default()
        }
    }
    pub fn reconcile(&mut self, state: &mut State, settings: &Settings) {
        if self.pause.as_ref().is_some_and(|(name, _)| {
            !settings.allows_node(name) || state.active.as_ref() != Some(name)
        }) {
            self.pause = None;
            state.paused = false;
        }
        if let Some(scan) = self.paths.take() {
            scan.cancel();
        }
        if let Some(check) = self.check.take() {
            let _ = check
                .command
                .reply
                .send((409, json!({"error":"route_unavailable"})));
        }
    }

    pub fn paused_settings(&self, settings: &Settings) -> Option<Settings> {
        let (name, _) = self.pause.as_ref()?;
        let mut frozen = settings.clone();
        frozen.fixed_node = Some(name.clone());
        Some(frozen)
    }

    pub fn command(
        &mut self,
        cmd: Command,
        paths: &Paths,
        settings: &mut Settings,
        state: &mut State,
        nodes: &[Node],
    ) -> Action {
        if cmd.reply.is_closed() {
            return Action::None;
        }
        if cmd.path == "/v1/reload" {
            return Action::Reload(Some(cmd));
        }
        if cmd.path == "/v1/paths" {
            if self.paths.is_some() || self.check.is_some() {
                let _ = cmd.reply.send((409, json!({"error":"busy"})));
            } else {
                self.paths = super::paths::Scan::prepare(cmd, settings, state, nodes);
            }
            return Action::None;
        }
        if cmd.path == "/v1/check" {
            return match self.prepare_check(settings, state, nodes, &cmd.body) {
                Ok((url, remaining)) => {
                    self.check = Some(Check {
                        command: cmd,
                        url,
                        remaining,
                        results: Vec::new(),
                    });
                    Action::None
                }
                Err((code, reason)) => {
                    let _ = cmd.reply.send((code, json!({"error":reason})));
                    Action::None
                }
            };
        }
        match self.change(&cmd.path, cmd.body, paths, settings, state, nodes) {
            Ok(action) => {
                let _ = cmd.reply.send((202, json!({"accepted":true})));
                action
            }
            Err(error) => {
                let _ = cmd.reply.send(error);
                Action::None
            }
        }
    }

    fn change(
        &mut self,
        path: &str,
        body: Value,
        paths: &Paths,
        settings: &mut Settings,
        state: &mut State,
        nodes: &[Node],
    ) -> Result<Action, (u16, Value)> {
        let empty = body == json!({});
        match path {
            "/v1/refresh" if empty => Ok(Action::Refresh),
            "/v1/pause" if empty => {
                if self.pause.is_none() {
                    let active = state
                        .active
                        .clone()
                        .filter(|_| state.status == "healthy" || state.status == "degraded")
                        .ok_or((409, json!({"error":"no_route"})))?;
                    self.pause = Some((active, state.preferred.clone()));
                    state.paused = true;
                }
                Ok(Action::Rescan)
            }
            "/v1/resume" if empty => {
                if let Some((_, preferred)) = self.pause.take() {
                    state.preferred = preferred;
                    state.paused = false;
                }
                Ok(Action::Rescan)
            }
            _ => {
                let service = path
                    .strip_prefix("/v1/services/")
                    .and_then(|p| p.strip_suffix("/route"));
                if path != "/v1/route" && service.is_none() {
                    return Err((400, json!({"error":"invalid_request"})));
                }
                let req: RouteRequest = serde_json::from_value(body)
                    .map_err(|_| (400, json!({"error":"invalid_request"})))?;
                let node = (req.node != "auto").then_some(req.node);
                if node
                    .as_deref()
                    .is_some_and(|n| !allowed(settings, nodes, n))
                {
                    return Err((404, json!({"error":"unknown_node"})));
                }
                let mut updated = settings.clone();
                assign(&mut updated, service, node.clone())
                    .ok_or((404, json!({"error":"unknown_service"})))?;
                if !updated.pins_match_filters() {
                    return Err((409, json!({"error":"filtered_pin"})));
                }
                crate::routing::validate_pins(&updated)
                    .map_err(|_| (409, json!({"error":"conflicting_pins"})))?;
                let persist = || -> Result<()> {
                    if req.persist {
                        paths.update_settings(|| {
                            let mut current = paths.load_settings()?;
                            assign(&mut current, service, node.clone()).ok_or_else(|| {
                                anyhow::anyhow!(crate::runtime_text::message!(invalid_service))
                            })?;
                            Ok(current)
                        })?;
                    }
                    Ok(())
                };
                if let Some(name) = &node {
                    let scope =
                        service.and_then(|s| settings.services.iter().position(|r| r.name == s));
                    use crate::relay::SelectionError;
                    let timeout = std::time::Duration::from_secs(settings.drain_seconds);
                    self.sessions
                        .select(name, scope, req.sessions, timeout, persist)
                        .map_err(|error| match error {
                            SelectionError::Save => (409, json!({"error":"save_failed"})),
                            SelectionError::ChoiceRequired(count) => (
                                409,
                                json!({
                                    "error":"sessions_choice_required",
                                    "active_sessions":count,
                                    "choices":["keep","close"]
                                }),
                            ),
                        })?;
                } else {
                    persist().map_err(|_| (409, json!({"error":"save_failed"})))?;
                }
                *settings = updated;
                if let Some(name) = service {
                    if let Some(status) = state.services.get_mut(name) {
                        status.preferred = None;
                    }
                    Ok(Action::Services)
                } else {
                    self.pause = None;
                    state.paused = false;
                    state.preferred = None;
                    Ok(Action::Rescan)
                }
            }
        }
    }

    fn prepare_check(
        &self,
        settings: &Settings,
        state: &State,
        nodes: &[Node],
        body: &Value,
    ) -> Result<(String, VecDeque<String>), (u16, &'static str)> {
        if self.paths.is_some() || self.check.is_some() {
            return Err((409, "busy"));
        }
        let req: CheckRequest =
            serde_json::from_value(body.clone()).map_err(|_| (400, "invalid_request"))?;
        if !valid_url(&req.url) {
            return Err((400, "invalid_url"));
        }
        let selected = match req.node.as_str() {
            "all" => None,
            "active" => Some(state.active.as_deref().ok_or((409, "no_route"))?),
            name => Some(name),
        };
        let remaining: VecDeque<_> = nodes
            .iter()
            .filter(|n| settings.allows_node(&n.name) && selected.is_none_or(|name| name == n.name))
            .map(|n| n.name.clone())
            .collect();
        if remaining.is_empty() {
            return Err((404, "unknown_node"));
        }
        Ok((req.url, remaining))
    }

    pub fn measure_paths(
        &mut self,
        settings: &Settings,
        pool: &Pool,
        nodes: &[Node],
        state: &State,
        wake: &std::sync::mpsc::SyncSender<()>,
    ) {
        if let Some(scan) = self.paths.take() {
            self.paths = scan.poll(settings, state, nodes, pool, wake);
        }
    }

    pub fn pending(&self) -> bool {
        self.check.is_some()
    }

    // Run at most one batch per monitor round. Re-check permissions after inventory changes.
    pub fn probe(&mut self, settings: &Settings, pool: &Pool, nodes: &[Node], state: &State) {
        let Some(mut check) = self.check.take() else {
            return;
        };
        if check.command.reply.is_closed() {
            return;
        }
        let mut config = settings.clone();
        config.check_url.clone_from(&check.url);
        let names: Vec<_> = check
            .remaining
            .drain(..check.remaining.len().min(4))
            .collect();
        let batch: Vec<_> = names
            .iter()
            .filter_map(|name| {
                nodes
                    .iter()
                    .find(|n| n.name == *name && settings.allows_node(name))
            })
            .collect();
        if batch.iter().any(|n| {
            state
                .nodes
                .get(&n.name)
                .is_some_and(|h| h.retry_at.is_some())
        }) {
            let _ = check
                .command
                .reply
                .send((409, json!({"error":"node_backoff"})));
            return;
        }
        let Some(single) = pool.single.as_ref().filter(|_| batch.len() == names.len()) else {
            let _ = check
                .command
                .reply
                .send((409, json!({"error":"route_unavailable"})));
            return;
        };
        for (node, result) in batch
            .iter()
            .zip(sessions::measure(&batch, &config, single, None))
        {
            let name =
                (!node.name.contains("://") && !node.name.contains('?')).then_some(&node.name);
            check.results.push(json!({"node":name,"available":result.is_ok(),"latency_ms":result.ok().map(|m|m.latency)}));
        }
        if check.remaining.is_empty() {
            let _ = check
                .command
                .reply
                .send((200, json!({"results":check.results})));
        } else {
            self.check = Some(check);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/control.rs"]
mod tests;
