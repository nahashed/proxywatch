use super::{Node, Registry, Settings, Single};
use crate::{runtime_text::message, storage::State};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, num::NonZeroUsize};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    Random,
    RoundRobin,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Balance {
    pub mode: Mode,
    pub max_nodes: NonZeroUsize,
}

impl Default for Balance {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            max_nodes: NonZeroUsize::new(2).unwrap(),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Members {
    mode: Mode,
    // Stable tag order keeps a change in relative latency from resetting the cycle.
    nodes: BTreeMap<String, String>,
}

impl Members {
    pub(super) fn covered_by(&self, registry: &Registry, settings: &Settings) -> bool {
        self.nodes.iter().all(|(tag, name)| {
            settings.allows_node(name)
                && registry
                    .get(tag)
                    .is_some_and(|probe| probe.names.contains(name))
        })
    }

    pub(super) fn apply(&self, routing: &mut Value) -> Result<()> {
        let strategy = match self.mode {
            Mode::Random => "random",
            Mode::RoundRobin => "roundrobin",
            Mode::Off => unreachable!(),
        };
        let main = routing["balancers"]
            .as_array_mut()
            .and_then(|all| all.iter_mut().find(|b| b["tag"] == "main"))
            .context(message!(xray_control))?;
        *main = json!({"tag":"main", "selector":self.nodes.keys().collect::<Vec<_>>(),
            "strategy":{"type":strategy}, "fallbackTag":"block"});
        Ok(())
    }
}

pub(super) fn choose(
    settings: &Settings,
    inventory: &[Node],
    state: &State,
    registry: &Registry,
) -> Result<BTreeMap<String, String>> {
    let mut nodes = BTreeMap::new();
    if state.active.is_none() {
        return Ok(nodes);
    }
    let mut ranked: Vec<_> = inventory
        .iter()
        .filter_map(|node| {
            if !settings.allows_node(&node.name) {
                return None;
            }
            let health = state.nodes.get(&node.name)?;
            if health.available != Some(true)
                || health.retry_at.is_some()
                || health.failure_stage.is_some()
            {
                return None;
            }
            Some((health.latency_ms?, node))
        })
        .collect();
    ranked.sort_by_key(|(latency, _)| *latency);
    for (_, node) in ranked {
        let tag = Single::registered_in(registry, node)?;
        nodes.entry(tag).or_insert_with(|| node.name.clone());
        if nodes.len() == settings.balance.max_nodes.get() {
            break;
        }
    }
    Ok(nodes)
}

impl Single {
    pub fn balanced_nodes(&self) -> Vec<&str> {
        self.balanced
            .iter()
            .flat_map(|pool| pool.nodes.values().map(String::as_str))
            .collect()
    }

    // A pin or pause can keep the existing primary. Apply it before probing,
    // even when the usual failover callback won't be called.
    pub fn suspend_balance(
        &mut self,
        settings: &Settings,
        inventory: &[Node],
        active: Option<&Node>,
    ) -> Result<()> {
        if settings.balance.mode != Mode::Off
            && let Some(pin) = &settings.fixed_node
        {
            self.select(active.filter(|n| &n.name == pin && inventory.contains(n)))?;
            self.balanced = None;
        }
        Ok(())
    }

    pub fn balance(
        &mut self,
        settings: &Settings,
        inventory: &[Node],
        state: &State,
    ) -> Result<()> {
        if state.active.is_none() && settings.allow_direct {
            if state.main_direct {
                return self.select_direct();
            }
            self.select(None)?;
            self.balanced = None;
            return Ok(());
        }
        let config = settings.balance;
        // Disabling the feature is a routing reload. Pins are already in
        // effect before the round, including a pause on the same primary.
        if config.mode == Mode::Off || settings.fixed_node.is_some() {
            return Ok(());
        }
        let nodes = choose(settings, inventory, state, &self.registry)?;
        if nodes.is_empty() {
            // Xray rejects an empty selector and leaves the previous pool live.
            self.select(None)?;
            self.balanced = None;
            return Ok(());
        }
        let next = Members {
            mode: config.mode,
            nodes,
        };
        for (tag, name) in &next.nodes {
            self.sessions.target(tag, None, name);
        }
        if self.balanced.as_ref() == Some(&next) {
            if self.selected.get_mut().unwrap().contains_key("main") {
                self.api.call("bo", &["-b", "main", "-r"], None)?;
                self.selected.get_mut().unwrap().remove("main");
            }
            return Ok(());
        }

        // Full rule replacement clears every override. Services use a block-only
        // selector until their previous selections are restored.
        let mut routing = self.dispatch.routing(&self.registry);
        next.apply(&mut routing)?;
        self.replace_rules(&routing)?;
        self.selected.get_mut().unwrap().remove("main");
        self.restore_overrides()?;
        self.balanced = Some(next);
        Ok(())
    }
}
