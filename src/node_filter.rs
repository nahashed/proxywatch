use crate::{
    routing::Service,
    runtime_text::message,
    storage::{Paths, Settings},
    subscription::{Node, Subscription, valid_node_name},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NodeFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

// Anchor both ends and consume intervening literals from left to right.
// No recursion or backtracking, even with a long run of wildcards.
fn matches(name: &str, pattern: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let Some((prefix, rest)) = pattern.split_once('*') else {
        return name == pattern;
    };
    let Some(tail) = name.strip_prefix(prefix) else {
        return false;
    };
    let mut parts = rest.split('*');
    let suffix = parts.next_back().unwrap_or_default();
    let Some(mut name) = tail.strip_suffix(suffix) else {
        return false;
    };
    for literal in parts {
        let Some((_, tail)) = name.split_once(literal) else {
            return false;
        };
        name = tail;
    }
    true
}

impl NodeFilter {
    pub fn empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.include.len() <= 512
                && self.exclude.len() <= 512
                && self
                    .include
                    .iter()
                    .chain(&self.exclude)
                    .all(|s| valid_node_name(s) && !s.contains("://")),
            message!(invalid_node_filter)
        );
        Ok(())
    }

    pub fn allows(&self, name: &str) -> bool {
        if self.empty() {
            return true;
        }
        let name = name.to_lowercase();
        let any = |patterns: &[String]| patterns.iter().any(|p| matches(&name, p));
        (self.include.is_empty() || any(&self.include)) && !any(&self.exclude)
    }
}

#[derive(Debug)]
pub struct EmptyFilter(pub Option<usize>);

impl std::fmt::Display for EmptyFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(index) => f.write_str(&message!(empty_service_filter, index)),
            None => f.write_str(message!(empty_node_filter)),
        }
    }
}
impl std::error::Error for EmptyFilter {}

impl Settings {
    pub fn filtered(&self) -> bool {
        !self.node_filter.empty() || self.services.iter().any(|s| !s.node_filter.empty())
    }

    pub fn filters_changed(&self, other: &Self) -> bool {
        self.node_filter != other.node_filter
            || self
                .services
                .iter()
                .map(|s| &s.node_filter)
                .filter(|f| !f.empty())
                .ne(other
                    .services
                    .iter()
                    .map(|s| &s.node_filter)
                    .filter(|f| !f.empty()))
            || self.filtered() && self.excluded_nodes != other.excluded_nodes
    }

    pub fn validate_filters(&self) -> Result<()> {
        self.node_filter.validate()?;
        for service in &self.services {
            ensure!(
                service.own_route || service.node_filter.empty(),
                message!(filter_requires_route)
            );
            service.node_filter.validate()?;
        }
        ensure!(self.pins_match_filters(), message!(filtered_pin));
        Ok(())
    }

    pub fn pins_match_filters(&self) -> bool {
        self.fixed_node
            .as_deref()
            .is_none_or(|name| self.can_pin_main(name))
            && self.services.iter().all(|service| {
                service
                    .fixed_node
                    .as_deref()
                    .is_none_or(|name| self.service_filter(service).allows(name))
            })
    }

    pub fn can_pin_main(&self, name: &str) -> bool {
        self.node_filter.allows(name) && self.services.iter().all(|s| s.node_filter.allows(name))
    }

    fn service_filter<'a>(&'a self, service: &'a Service) -> &'a NodeFilter {
        if service.node_filter.empty() {
            &self.node_filter
        } else {
            &service.node_filter
        }
    }

    pub fn allows_service_node(&self, service: &Service, name: &str) -> bool {
        self.fixed_node.as_deref().is_none_or(|pin| pin == name)
            && self.service_filter(service).allows(name)
            && !self.excluded_nodes.iter().any(|excluded| excluded == name)
    }

    // Keep service-only profiles in the shared engine, never in the main scan.
    // Pins are temporary. A later "auto" must be able to use the same inventory.
    pub fn filter_nodes(&self, nodes: &mut Vec<Node>) -> Result<()> {
        if !self.filtered() {
            return Ok(());
        }
        nodes.retain(|node| !self.excluded_nodes.contains(&node.name));
        ensure!(
            nodes.iter().any(|n| self.node_filter.allows(&n.name)),
            EmptyFilter(None)
        );
        for (i, service) in self.services.iter().enumerate() {
            if !service.node_filter.empty() {
                ensure!(
                    nodes.iter().any(|n| service.node_filter.allows(&n.name)),
                    EmptyFilter(Some(i + 1))
                );
            }
        }
        nodes.retain(|node| {
            self.node_filter.allows(&node.name)
                || self
                    .services
                    .iter()
                    .any(|s| !s.node_filter.empty() && s.node_filter.allows(&node.name))
        });
        Ok(())
    }

    pub fn prepare_inventory(&self, data: &mut Subscription) -> Result<()> {
        crate::single::fragment::filter(self, data);
        self.filter_nodes(&mut data.nodes)
    }
}

impl Paths {
    // Save must stay offline. Defer a remote source without a matching cache
    // to the monitor, which validates it before committing the first refresh.
    pub fn validate_settings(&self, settings: &Settings) -> Result<()> {
        settings.validate_for_save()?;
        if settings.filtered()
            && !settings.subscription_url.is_empty()
            && let Some(mut data) = crate::monitor::cached_subscription(self, settings)?
        {
            settings.prepare_inventory(&mut data)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/node_filter.rs"]
mod tests;
